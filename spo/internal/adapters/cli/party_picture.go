package cli

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"image"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/app/parties"
	"github.com/mochipool/workbench/spo/internal/app/peerlink"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/platform/uihint"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/peerport"
)

// A link card as a picture to hand out, the scan of one with a camera, and access that
// ends by itself.

const (
	// pictureLife is how long a card is taken that was drawn as a picture: it is handed
	// out like a business card. A card file is taken for party.MaxCardLifetime.
	pictureLife = 365 * 24 * time.Hour
	// maxPictureFile bounds a picture that is read: a telephone's photograph fits.
	maxPictureFile = 32 << 20
	// scanFor is how long a scan keeps the camera on.
	scanFor = 3 * time.Minute
	dayTime = "2006-01-02 15:04 MST"
)

// isPicture reports that a card is to be drawn: the name of its file says so.
func isPicture(path string) bool { return strings.EqualFold(filepath.Ext(path), ".svg") }

// lifetime reads a length of time: a duration of Go, or days as "30d".
func lifetime(s string) (time.Duration, error) {
	if n, ok := strings.CutSuffix(s, "d"); ok {
		if d, err := strconv.Atoi(n); err == nil && d > 0 && d <= 366 {
			return time.Duration(d) * 24 * time.Hour, nil
		}
	} else if d, err := time.ParseDuration(s); err == nil && d > 0 {
		return d, nil
	}
	return 0, fmt.Errorf("%q is no length of time: write 45m, 4h or 30d", s)
}

// accessEnd is the end of access that lasts for s from now, zero for "".
func accessEnd(s string, now time.Time) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	d, err := lifetime(s)
	if err != nil {
		return time.Time{}, err
	}
	until := now.Add(d).UTC().Truncate(time.Second)
	if party.CheckUntil(until, now) != nil {
		return time.Time{}, errors.New("temporary access lasts from one minute to 90 days")
	}
	return until, nil
}

// readCardFile reads what holds a card: the file of spo party card export, a picture
// of it (SVG, PNG, JPEG or GIF), or an identity document.
//
// spec: SPO-Xpeerlink-OUT-212
func (a *app) readCardFile(path string) ([]byte, cardPicture, error) {
	var pic cardPicture
	f, err := os.Open(path)
	if err != nil {
		return nil, pic, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxPictureFile+1))
	if err != nil {
		return nil, pic, err
	}
	if a.d.Cards != nil && len(b) <= maxPictureFile {
		text, inside, picture, err := a.d.Cards.ReadFile(b)
		if err != nil {
			return nil, pic, fmt.Errorf("%s: %w", path, err)
		}
		if picture {
			pic.is = true
			if inside {
				pic.svg = b
				b, err = peerlink.FromInside(text)
			} else {
				b, err = peerlink.FromText(text)
			}
			if err != nil {
				return nil, pic, fmt.Errorf("%s: the card in it: %w", path, err)
			}
		}
	}
	if len(b) > peerlink.MaxCardFile {
		return nil, pic, fmt.Errorf("%s is larger than a link card may be", path)
	}
	return b, pic, nil
}

// cardPicture is where a card came from: svg is the file when it was one that spo drew.
type cardPicture struct {
	is  bool
	svg []byte
}

// checkPicture compares an SVG with the card inside it, whose signature was checked: it
// draws the card again. A program reads the card inside, and a person the picture, so the
// two must say the same. It returns what the operator is told, "" for no picture.
//
// spec: SPO-Xpeerlink-INV-213
func (a *app) checkPicture(pic cardPicture, file []byte, c peerlink.Card) (string, error) {
	const look = "Compare the picture with the line above: that line is signed, the letters on a picture are not"
	if !pic.is {
		return "", nil
	}
	if pic.svg == nil {
		return "only its QR code was read. " + look, nil
	}
	face, err := cardFace(file, c)
	if err != nil {
		return "", err
	}
	same, known, err := a.d.Cards.Same(pic.svg, face)
	switch {
	case err != nil:
		return "", err
	case !known:
		return "not drawn by this version of spo, so it was not compared. " + look, nil
	case !same:
		return "", errors.New("the picture does not show what the signed card inside it says: it was changed after its maker drew it, or saved again by another program. Nothing was taken from it. Ask its maker for the file again")
	}
	return "checked: it shows exactly what its maker signed", nil
}

// cardLine is what a card says on its front, for the operator.
func cardLine(c peerlink.Card) string {
	f := cardWords(c)
	out := f.Kind + ", " + strconv.Quote(safePlain(f.Name))
	if f.Title != "" {
		out += ", " + strconv.Quote(safePlain(f.Title))
	}
	return out + ", " + strings.Join(f.Lines, ", ")
}

// cardWords are the words on a card. The first four groups of the fingerprint are not on
// the picture: who takes the card in must hear them from its maker (SPO-Xparty-PR-001).
func cardWords(c peerlink.Card) peerport.CardFace {
	f := peerport.CardFace{Kind: "OPERATOR CARD", Name: c.Document.Identity.Label, Title: c.Title, Made: c.Created, Until: c.ValidUntil,
		Lines: []string{"until " + c.ValidUntil.Format("2 January 2006")}}
	if f.Name == "" {
		f.Name = "A pool operator"
	}
	if !c.AccessUntil.IsZero() {
		to := c.Title
		if to == "" {
			to = "one party"
		}
		f.Kind, f.Title = "ACCESS CARD", "for "+to
		f.Lines = []string{"until " + c.AccessUntil.Format("2 January 2006, 15:04 MST")}
	}
	return f
}

// cardFace is the picture of a card file. Everything in it comes from the signed content.
//
// spec: SPO-Xpeerlink-OUT-212, SPO-Xpeerlink-OUT-211
func cardFace(file []byte, c peerlink.Card) (f peerport.CardFace, err error) {
	f = cardWords(c)
	if f.Text, err = peerlink.CardText(file); err != nil {
		return f, err
	}
	if f.Inside, err = peerlink.CardInside(file); err != nil {
		return f, err
	}
	f.Art = cardArt(c.Document.Identity.Fingerprint())
	return f, nil
}

func cardArt(fp party.Fingerprint) [32]byte {
	return sha256.Sum256(append([]byte("spo/card-art/v1"), fp[:]...))
}

// peerFace is the card of an enrolled party for this device's own screen: the look of
// the one they print, with what this workspace knows of them and no code.
//
// spec: SPO-Xpeerlink-OUT-215
func peerFace(p party.Party) peerport.CardFace {
	f := peerport.CardFace{Kind: "OPERATOR CARD", Name: safePlain(p.Identity.Label), Title: safePlain(p.Name), Art: cardArt(p.Fingerprint)}
	if f.Name == "" {
		f.Name = f.Title
	}
	if f.Title == f.Name {
		f.Title = ""
	}
	if !p.EnrolledAt.IsZero() {
		f.Lines = append(f.Lines, "with you since "+p.EnrolledAt.UTC().Format("2 January 2006"))
	}
	if !p.Until.IsZero() {
		f.Lines = append(f.Lines, "until "+p.Until.UTC().Format("2 January 2006, 15:04 MST"))
	}
	return f
}

func (a *app) drawCard(file []byte, c peerlink.Card) ([]byte, error) {
	if a.d.Cards == nil {
		return nil, errors.New("this build cannot draw a card: write it to a file whose name does not end in .svg")
	}
	f, err := cardFace(file, c)
	if err != nil {
		return nil, err
	}
	return a.d.Cards.Draw(f)
}

func checkTitle(s string) error {
	if party.CheckCardTitle(s) != nil || s != safePlain(s) {
		return fmt.Errorf("--title is one line of at most %d characters", party.MaxCardTitle)
	}
	return nil
}

// reread is the card that was just made, as whoever gets it reads it.
func (r *partyRun) reread(file []byte) (peerlink.Card, error) {
	return peerlink.ReadCard(r.kit().Kit, file, r.env.Clock.Now())
}

func untilText(p party.Party) string {
	switch {
	case p.Until.IsZero():
		return ""
	case p.State == party.StateEnded:
		return "access ended " + p.Until.Format(dayTime)
	}
	return "temporary access until " + p.Until.Format(dayTime)
}

// giveAccess lets a party in until that time, or with no end.
//
// spec: SPO-Xparty-INV-404
func (r *partyRun) giveAccess(ctx context.Context, name string, until time.Time) (party.Party, error) {
	p, err := parties.Access{Store: r.s.Store, Registry: r.kit().Registry, Clock: r.env.Clock}.Run(ctx, name, until)
	switch {
	case errors.Is(err, ports.ErrNotFound):
		return p, fmt.Errorf("no party named %q: see spo party list", name)
	case errors.Is(err, party.ErrAlreadyRevoked):
		return p, fmt.Errorf("%s was revoked, and that has no way back: enroll them again under another name", name)
	case err != nil:
		return p, err
	}
	allowLive(p)
	refreshLinks(ctx)
	return p, nil
}

func (a *app) partyAccessCommand() *cobra.Command {
	var life string
	var always, yes bool
	cmd := &cobra.Command{
		Use:   "access NAME (--valid-for TIME | --always) [--yes]",
		Short: "Say until when an enrolled party is let in",
		Long: `Give an enrolled party access for a time (45m, 4h, 30d; at most 90 days), or for
always. When the time is over the party is treated like a revoked one: a running
session ends its connection within seconds, and nothing of it is taken. Unlike a
revoked party it can be given access again with this command, without comparing the
fingerprint anew.

A party is enrolled for a time from the start with spo party enroll --valid-for.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if always == (life != "") {
				return errors.New("give either --valid-for TIME or --always")
			}
			return a.party(cmd, nil, []Need{CapClock}, func(ctx context.Context, r *partyRun) error {
				until, err := accessEnd(life, r.env.Clock.Now())
				if err != nil {
					return err
				}
				q := fmt.Sprintf("Let %s in with no end?", safePlain(args[0]))
				if !always {
					q = fmt.Sprintf("Let %s in until %s, and not after?", safePlain(args[0]), until.Format(dayTime))
				}
				if ok, err := a.confirm(ctx, q, yes); err != nil || !ok {
					return errors.Join(err, errors.New("nothing was changed"))
				}
				p, err := r.giveAccess(ctx, args[0], until)
				if err != nil {
					return err
				}
				if always {
					fmt.Fprintf(a.d.Out, "%s has access with no end.\n", p.Name)
					return nil
				}
				fmt.Fprintf(a.d.Out, "%s has %s.\nTheir own device ends its side when they took your access card in: spo party card access %s FILE.svg --valid-for TIME\n", p.Name, untilText(p), p.Name)
				return nil
			})
		},
	}
	cmd.Flags().StringVar(&life, "valid-for", "", "how long, from now: 45m, 4h or 30d")
	cmd.Flags().BoolVar(&always, "always", false, "with no end")
	cmd.Flags().BoolVar(&yes, "yes", false, "do not ask")
	return cmd
}

func (a *app) partyCardAccessCommand() *cobra.Command {
	var life string
	var overwrite bool
	cmd := &cobra.Command{
		Use:   "access NAME FILE --valid-for TIME [--overwrite]",
		Short: "Make an access card: it lets one party in for a time",
		Long: `Make a card that lets NAME reach this device until its time is over, for a
session you hold once. It is sealed: nobody else can use it, even with a copy.

NAME is enrolled first, for a time, from their own card:

  spo party card scan their.card
  spo party enroll their.card --as bob --role signer --valid-for 4h
  spo party card access bob for-bob.svg --valid-for 4h

They take yours in with spo party enroll for-bob.svg, and their device ends its side at
the same time. This device ends the access by itself, whatever theirs does.

FILE that ends in .svg is drawn as a picture with a QR code; any other name gives a
card file. A party that has access with no end needs no access card, and is refused.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if life == "" {
				return errors.New("--valid-for TIME says how long: 45m, 4h or 30d")
			}
			return a.party(cmd, nil, []Need{CapClock, needNetwork{}}, func(ctx context.Context, r *partyRun) error {
				until, err := accessEnd(life, r.env.Clock.Now())
				if err != nil {
					return err
				}
				var p party.Party
				if err := r.s.Store.View(ctx, func(rd ports.NamedReader) error { p, err = r.kit().Registry.ByName(rd, args[0]); return err }); err != nil {
					if errors.Is(err, ports.ErrNotFound) {
						return fmt.Errorf("no party named %q. Enroll them first, from their card: spo party enroll CARD --as %s --role signer --valid-for %s", args[0], safePlain(args[0]), life)
					}
					return err
				}
				if p.State == party.StateActive && p.Until.IsZero() {
					return fmt.Errorf("%s has access with no end already, so an access card would take away, not give. For the usual card: spo party card export FILE --for %s. To end their access at a time: spo party access %s --valid-for %s", p.Name, p.Name, p.Name, life)
				}
				if p, err = r.giveAccess(ctx, p.Name, until); err != nil {
					return err
				}
				return r.exportCard(ctx, cardExport{file: args[1], name: p.Name, noProof: isPicture(args[1]), overwrite: overwrite, access: until})
			})
		},
	}
	cmd.Flags().StringVar(&life, "valid-for", "", "how long, from now: 45m, 4h or 30d")
	cmd.Flags().BoolVar(&overwrite, "overwrite", false, "replace FILE")
	return cmd
}

// ---- the scan ------------------------------------------------------------------

func (a *app) partyCardScanCommand() *cobra.Command {
	var device string
	var overwrite bool
	return addScanFlags(&cobra.Command{
		Use:         "scan FILE [--camera DEVICE] [--overwrite]",
		Short:       "Scan a link card with the camera, and keep it in FILE",
		Annotations: map[string]string{uihint.Frames: "true"},
		Long: `Switch the camera of this computer on, show what it sees, and write the card to
FILE as soon as its QR code is read. Hold the card flat before the camera, so that it
fills most of the picture. Ctrl-C ends it. Pictures are not kept.

Nothing is enrolled by this: take the card in with spo party enroll FILE, which checks
it and asks for the four groups that its maker reads to you.

Without a camera, give the picture itself to spo party enroll or spo party card
import: a photograph, a screenshot or the SVG.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if isPicture(args[0]) {
				return errors.New("the scan writes a card file and not a picture: name it like their.card")
			}
			if a.d.Camera == nil || a.d.Cards == nil {
				return errors.New("this build uses no camera: give the picture of the card to spo party enroll")
			}
			if _, err := os.Lstat(args[0]); err == nil && !overwrite {
				return fmt.Errorf("%s exists (use --overwrite to replace it)", args[0])
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), scanFor)
			defer cancel()
			file, err := a.scanCard(ctx, device)
			if err != nil {
				if errors.Is(err, context.DeadlineExceeded) {
					return fmt.Errorf("no card was read in %s, and the camera is off again. More light, or a larger picture of the card, helps; or give a photograph of it to spo party enroll", scanFor)
				}
				return err
			}
			if err := writeCard(args[0], file, overwrite); err != nil {
				return err
			}
			fmt.Fprintf(a.d.Out, "A card was read and is in %s. Nothing is trusted yet.\nTalk to its maker, who reads you the first four groups of their fingerprint, and take it in:\n  spo party enroll %s --as NAME --role ROLE        (spo party card import %s if they are enrolled already)\n", args[0], args[0], args[0])
			return nil
		},
	}, &device, &overwrite)
}

func addScanFlags(c *cobra.Command, device *string, overwrite *bool) *cobra.Command {
	c.Flags().StringVar(device, "camera", "", "the camera, such as /dev/video2 (default: the first that works)")
	c.Flags().BoolVar(overwrite, "overwrite", false, "replace FILE")
	return c
}

func writeCard(path string, b []byte, overwrite bool) error {
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if overwrite {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return fmt.Errorf("%w (use --overwrite to replace it)", err)
	}
	_, err = f.Write(b)
	return errors.Join(err, f.Close())
}

// scanCard shows what the camera sees until there is a card in it.
//
// spec: SPO-Xpeerlink-IF-210
func (a *app) scanCard(ctx context.Context, device string) ([]byte, error) {
	shots, err := a.d.Camera.Open(device)
	if err != nil {
		return nil, err
	}
	defer shots.Close()
	name := safePlain(shots.Name())
	size, _ := a.term.(sizer)
	see := false
	if size != nil {
		_, _, see = size.Size()
	}
	// a terminal, or the TUI, which collects the output; pictures do not go to a file
	_, file := a.d.Out.(*os.File)
	tty := stdoutIsTerminal(a.d.Out)
	see = see && (tty || !file)
	ends := ""
	if see {
		clear := uihint.FrameStart
		if tty {
			clear += "\x1b[?1049l"
		}
		defer fmt.Fprint(a.d.Out, clear)
	}
	if see && tty { // on a screen of its own, so that the pictures do not fill the scrollback
		ends = "   Ctrl-C ends"
		fmt.Fprint(a.d.Out, "\x1b[?1049h")
	} else if !see {
		fmt.Fprintf(a.d.Out, "The camera %s is on. Hold the card before it.\n", name)
	}
	hint := "Hold the card flat, so that it fills most of the picture."
	for {
		img, err := shots.Next(ctx)
		if err != nil {
			return nil, err
		}
		text, err := a.d.Cards.ReadImage(img)
		if err == nil {
			file, err := peerlink.FromText(text)
			if err == nil {
				return file, nil
			}
			hint = "This is a QR code, but not a card of spo." // the text of a stranger is not shown
		} else if !errors.Is(err, peerport.ErrNoCardSeen) {
			return nil, err
		}
		if see {
			cols, rows, _ := size.Size()
			fmt.Fprintf(a.d.Out, "%sCamera %s%s\n%s%s\n", uihint.FrameStart, name, ends, shade(img, min(cols, 100), max(rows-10, 6)), hint)
		}
	}
}

// shade draws a picture with five shades of a character cell, which is about twice as
// high as it is wide.
func shade(img *image.Gray, cols, rows int) string {
	w, h := img.Rect.Dx(), img.Rect.Dy()
	if w == 0 || h == 0 {
		return ""
	}
	cols = max(min(cols, rows*2*w/h), 8)
	rows = max(cols*h/w/2, 1)
	cell := make([]int, cols*rows)
	lo, hi := 255, 0
	for y := range rows {
		for x := range cols {
			x0, x1, y0, y1 := x*w/cols, max((x+1)*w/cols, x*w/cols+1), y*h/rows, max((y+1)*h/rows, y*h/rows+1)
			sum := 0
			for py := y0; py < y1; py++ {
				for _, v := range img.Pix[py*img.Stride+x0 : py*img.Stride+x1] {
					sum += int(v)
				}
			}
			v := sum / ((x1 - x0) * (y1 - y0))
			cell[y*cols+x], lo, hi = v, min(lo, v), max(hi, v)
		}
	}
	shades := []rune(" ░▒▓█")
	var b strings.Builder
	for i, v := range cell {
		b.WriteRune(shades[min((v-lo)*len(shades)/max(hi-lo+1, 1), len(shades)-1)])
		if i%cols == cols-1 {
			b.WriteByte('\n')
		}
	}
	return b.String()
}
