//go:build !unix

package main

// sessionLeader: there are no sessions to ask about here.
func sessionLeader() bool { return false }
