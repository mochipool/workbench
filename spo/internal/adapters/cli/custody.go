package cli

import (
	"github.com/mochipool/workbench/spo/internal/ports/custodyport"
)

// The sealed workspace as Custody's port has it (ports/custodyport), by the names this
// package and the composition root use.
type (
	SealedOps         = custodyport.SealedOps
	OpenOptions       = custodyport.OpenOptions
	RestoreOptions    = custodyport.RestoreOptions
	RestoreReport     = custodyport.RestoreReport
	CarriedCounter    = custodyport.CarriedCounter
	Head              = custodyport.Head
	VerifyReport      = custodyport.VerifyReport
	PayloadVerifier   = custodyport.PayloadVerifier
	BackupFacts       = custodyport.BackupFacts
	CheckpointFacts   = custodyport.CheckpointFacts
	WorkspaceInfo     = custodyport.WorkspaceInfo
	FactorOpen        = custodyport.FactorOpen
	AddBackendRequest = custodyport.AddBackendRequest
	RotateRequest     = custodyport.RotateRequest
	RemoveSlotRequest = custodyport.RemoveSlotRequest
	FactorReauth      = custodyport.FactorReauth
	MigrateOptions    = custodyport.MigrateOptions
	MigrateReport     = custodyport.MigrateReport
	Slot              = custodyport.Slot
	SealedStore       = custodyport.SealedStore
	ColdOpen          = custodyport.ColdOpen
	ColdFactors       = custodyport.ColdFactors
	ColdWrapCounter   = custodyport.ColdWrapCounter
	ColdProblemLister = custodyport.ColdProblemLister
	ColdVerifier      = custodyport.ColdVerifier
)
