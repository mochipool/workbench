//go:build unix && !darwin

package secret

// systemLimits: nothing to add where the limit of the process is the only one.
func systemLimits() string { return "" }
