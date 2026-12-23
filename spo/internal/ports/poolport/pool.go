package poolport

import "github.com/mochipool/workbench/spo/internal/domain/pool"

// PoolCertificateBuilder makes the pool certificates exactly as cardano-cli
// `stake-pool registration-certificate` and `deregistration-certificate`
// write them (spec/domain/ports.md `Ledger.makeCertificate`).
type PoolCertificateBuilder interface {
	BuildPoolRegistration(spec pool.RegistrationSpec) (pool.Certificate, error)
	BuildPoolRetirement(spec pool.RetirementSpec) (pool.Certificate, error)
}

// PoolCertificateDecoder reads a pool certificate file back, structurally.
type PoolCertificateDecoder interface {
	DecodePoolCertificate(envelope []byte) (pool.Certificate, error)
}

// PoolMetadataHasher gives the hash of a metadata file as `cardano-cli
// stake-pool metadata-hash` does, and refuses what that command refuses.
type PoolMetadataHasher interface {
	MetadataHash(doc []byte) ([32]byte, error)
}
