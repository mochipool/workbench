package native

import (
	"errors"
	"fmt"
	"maps"
	"math"
	"strconv"

	"github.com/blinklabs-io/gouroboros/cbor"
	"github.com/blinklabs-io/gouroboros/ledger/common"
	"github.com/blinklabs-io/gouroboros/ledger/conway"

	"github.com/mochipool/workbench/spo/internal/domain/governance"
)

// The parameter-change action, as cardano-cli 11.2.3.0 `governance action
// create-protocol-parameters-update` writes it:
//
//	[0, previous id / null, {key: value, ...}, guardrails script hash / null]
//
// The update is a map whose keys are the ledger's parameter numbers in
// ascending order. Integers are written in their shortest form, a rational as
// a tag-30 pair [numerator, denominator] in lowest terms, the execution-unit
// prices as [memory price, step price] and the unit limits as [memory, steps]
// (cardano-cli takes the limits as `(steps,memory)`). A cost model is an
// indefinite-length array, as the ledger writes it for the update.
//
// The numbers, the order and the types are those of gouroboros'
// ConwayProtocolParameterUpdate. Here is only which of its fields each parameter
// of the domain sets.
type paramUpdate = conway.ConwayProtocolParameterUpdate

// paramFields gives the field of a parameter that has one of its own. The
// prices, the unit limits, the cost models and the voting thresholds are below.
var paramFields = map[string]func(*paramUpdate) any{
	"min-fee-linear":                 func(u *paramUpdate) any { return &u.MinFeeA },
	"min-fee-constant":               func(u *paramUpdate) any { return &u.MinFeeB },
	"max-block-body-size":            func(u *paramUpdate) any { return &u.MaxBlockBodySize },
	"max-tx-size":                    func(u *paramUpdate) any { return &u.MaxTxSize },
	"max-block-header-size":          func(u *paramUpdate) any { return &u.MaxBlockHeaderSize },
	"key-reg-deposit-amt":            func(u *paramUpdate) any { return &u.KeyDeposit },
	"pool-reg-deposit":               func(u *paramUpdate) any { return &u.PoolDeposit },
	"pool-retirement-epoch-interval": func(u *paramUpdate) any { return &u.MaxEpoch },
	"number-of-pools":                func(u *paramUpdate) any { return &u.NOpt },
	"pool-influence":                 func(u *paramUpdate) any { return &u.A0 },
	"monetary-expansion":             func(u *paramUpdate) any { return &u.Rho },
	"treasury-expansion":             func(u *paramUpdate) any { return &u.Tau },
	"min-pool-cost":                  func(u *paramUpdate) any { return &u.MinPoolCost },
	"utxo-cost-per-byte":             func(u *paramUpdate) any { return &u.AdaPerUtxoByte },
	"max-value-size":                 func(u *paramUpdate) any { return &u.MaxValueSize },
	"collateral-percent":             func(u *paramUpdate) any { return &u.CollateralPercentage },
	"max-collateral-inputs":          func(u *paramUpdate) any { return &u.MaxCollateralInputs },
	"min-committee-size":             func(u *paramUpdate) any { return &u.MinCommitteeSize },
	"committee-term-length":          func(u *paramUpdate) any { return &u.CommitteeTermLimit },
	"governance-action-lifetime":     func(u *paramUpdate) any { return &u.GovActionValidityPeriod },
	"new-governance-action-deposit":  func(u *paramUpdate) any { return &u.GovActionDeposit },
	"drep-deposit":                   func(u *paramUpdate) any { return &u.DRepDeposit },
	"drep-activity":                  func(u *paramUpdate) any { return &u.DRepInactivityPeriod },
	"ref-script-cost-per-byte":       func(u *paramUpdate) any { return &u.MinFeeRefScriptCostPerByte },
}

func poolThresholds(t *conway.PoolVotingThresholds) map[string]*cbor.Rat {
	return map[string]*cbor.Rat{
		"pool-voting-threshold-motion-no-confidence":    &t.MotionNoConfidence,
		"pool-voting-threshold-committee-normal":        &t.CommitteeNormal,
		"pool-voting-threshold-committee-no-confidence": &t.CommitteeNoConfidence,
		"pool-voting-threshold-hard-fork-initiation":    &t.HardForkInitiation,
		"pool-voting-threshold-pp-security-group":       &t.PpSecurityGroup,
	}
}

func drepThresholds(t *conway.DRepVotingThresholds) map[string]*cbor.Rat {
	return map[string]*cbor.Rat{
		"drep-voting-threshold-motion-no-confidence":    &t.MotionNoConfidence,
		"drep-voting-threshold-committee-normal":        &t.CommitteeNormal,
		"drep-voting-threshold-committee-no-confidence": &t.CommitteeNoConfidence,
		"drep-voting-threshold-update-to-constitution":  &t.UpdateToConstitution,
		"drep-voting-threshold-hard-fork-initiation":    &t.HardForkInitiation,
		"drep-voting-threshold-pp-network-group":        &t.PpNetworkGroup,
		"drep-voting-threshold-pp-economic-group":       &t.PpEconomicGroup,
		"drep-voting-threshold-pp-technical-group":      &t.PpTechnicalGroup,
		"drep-voting-threshold-pp-governance-group":     &t.PpGovGroup,
		"drep-voting-threshold-treasury-withdrawal":     &t.TreasuryWithdrawal,
	}
}

// maxCostModelValue bounds a cost-model value on either side of zero.
const maxCostModelValue = 1 << 62

// ledgerParamUpdate is the update of a canonical set (governance.CheckParams).
func ledgerParamUpdate(params []governance.ParamChange) (paramUpdate, error) {
	var u paramUpdate
	by := map[string]governance.ParamChange{}
	for _, p := range params {
		by[p.Name] = p
	}
	rat := func(name string) (cbor.Rat, error) {
		p, ok := by[name]
		if !ok {
			return cbor.Rat{}, fmt.Errorf("the parameter %s is missing from its group", name)
		}
		r, err := p.Rational()
		if err != nil {
			return cbor.Rat{}, err
		}
		return ledgerRat(r)
	}
	fill := func(group map[string]*cbor.Rat) error {
		for name, field := range group {
			r, err := rat(name)
			if err != nil {
				return err
			}
			*field = r
		}
		return nil
	}
	for _, p := range params {
		if field, ok := paramFields[p.Name]; ok {
			switch f := field(&u).(type) {
			case **uint:
				n, err := p.Uint()
				if err != nil {
					return u, err
				}
				v := uint(n)
				*f = &v
			case **uint64:
				n, err := p.Uint()
				if err != nil {
					return u, err
				}
				*f = &n
			case **cbor.Rat:
				r, err := rat(p.Name)
				if err != nil {
					return u, err
				}
				*f = &r
			}
			continue
		}
		if _, pools := poolThresholds(&conway.PoolVotingThresholds{})[p.Name]; pools {
			if u.PoolVotingThresholds == nil {
				u.PoolVotingThresholds = &conway.PoolVotingThresholds{}
				if err := fill(poolThresholds(u.PoolVotingThresholds)); err != nil {
					return u, err
				}
			}
			continue
		}
		if _, dreps := drepThresholds(&conway.DRepVotingThresholds{})[p.Name]; dreps {
			if u.DRepVotingThresholds == nil {
				u.DRepVotingThresholds = &conway.DRepVotingThresholds{}
				if err := fill(drepThresholds(u.DRepVotingThresholds)); err != nil {
					return u, err
				}
			}
			continue
		}
		switch p.Name {
		case "price-execution-memory", "price-execution-steps":
			mem, err := rat("price-execution-memory")
			if err != nil {
				return u, err
			}
			steps, err := rat("price-execution-steps")
			if err != nil {
				return u, err
			}
			u.ExecutionCosts = &common.ExUnitPrice{MemPrice: &mem, StepPrice: &steps}
		case "max-tx-execution-units", "max-block-execution-units":
			n, err := p.Units()
			if err != nil {
				return u, err
			}
			if n.Memory > math.MaxInt64 || n.Steps > math.MaxInt64 {
				return u, fmt.Errorf("the parameter %s is above 2^63-1", p.Name)
			}
			x := &common.ExUnits{Memory: int64(n.Memory), Steps: int64(n.Steps)}
			if p.Name == "max-tx-execution-units" {
				u.MaxTxExUnits = x
			} else {
				u.MaxBlockExUnits = x
			}
		case "cost-models":
			cm, err := p.CostModels()
			if err != nil {
				return u, err
			}
			u.CostModels = map[uint][]int64{}
			for lang, values := range cm {
				if err := checkCostModel(uint(lang), values); err != nil {
					return u, err
				}
				u.CostModels[uint(lang)] = values
			}
		default:
			return u, fmt.Errorf("no ledger field for the parameter %q", p.Name)
		}
	}
	return u, nil
}

func checkCostModel(lang uint, values []int64) error {
	if lang > 2 {
		return fmt.Errorf("the cost model language %d is not a known one", lang)
	}
	for _, v := range values {
		if v > maxCostModelValue || v < -1-maxCostModelValue {
			return errors.New("a cost model value is too large")
		}
	}
	return nil
}

// domainParamUpdate reads an update back into canonical parameter values.
func domainParamUpdate(u paramUpdate) ([]governance.ParamChange, error) {
	var out []governance.ParamChange
	add := func(name, value string) { out = append(out, governance.ParamChange{Name: name, Value: value}) }
	number := func(name string, v uint64) error {
		if max, ok := governance.ParamMax(name); ok && v > max {
			return fmt.Errorf("the parameter %s is %d, more than its ledger type holds (%d)", name, v, max)
		}
		add(name, strconv.FormatUint(v, 10))
		return nil
	}
	rat := func(name string, r *cbor.Rat) error {
		v, err := domainRat(r)
		if err != nil {
			return fmt.Errorf("the parameter %s: %w", name, err)
		}
		add(name, fmt.Sprintf("%d/%d", v.Num, v.Den))
		return nil
	}
	var err error
	for name, field := range paramFields {
		switch f := field(&u).(type) {
		case **uint:
			if *f != nil {
				err = number(name, uint64(**f))
			}
		case **uint64:
			if *f != nil {
				err = number(name, **f)
			}
		case **cbor.Rat:
			if *f != nil {
				err = rat(name, *f)
			}
		}
		if err != nil {
			return nil, err
		}
	}
	rats := map[string]*cbor.Rat{}
	if t := u.PoolVotingThresholds; t != nil {
		maps.Copy(rats, poolThresholds(t))
	}
	if t := u.DRepVotingThresholds; t != nil {
		maps.Copy(rats, drepThresholds(t))
	}
	if p := u.ExecutionCosts; p != nil {
		rats["price-execution-memory"], rats["price-execution-steps"] = p.MemPrice, p.StepPrice
	}
	for name, r := range rats {
		if err := rat(name, r); err != nil {
			return nil, err
		}
	}
	for name, x := range map[string]*common.ExUnits{"max-tx-execution-units": u.MaxTxExUnits, "max-block-execution-units": u.MaxBlockExUnits} {
		if x == nil {
			continue
		}
		if x.Memory < 0 || x.Steps < 0 {
			return nil, fmt.Errorf("the parameter %s is negative", name)
		}
		add(name, governance.Units{Memory: uint64(x.Memory), Steps: uint64(x.Steps)}.Text())
	}
	if u.CostModels != nil {
		cm := governance.CostModels{}
		for lang, values := range u.CostModels {
			if err := checkCostModel(lang, values); err != nil {
				return nil, err
			}
			cm[uint8(lang)] = values
		}
		add("cost-models", cm.Text())
	}
	// The ledger's order. A file from another tool is read as it is: the
	// upstream-only rules of CheckParams (no zero NATURAL) are not applied to it.
	return governance.SortParams(out), nil
}
