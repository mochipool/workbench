package ports

// Pool artefacts of registration and retirement (SPO-Pfiles-OUT-017 to
// OUT-023). The Name of a reference is the pool name; for PoolWitnessFile it
// is `<pool>_<slot>_<id>` (pool.TransferFileName).
const (
	PoolDescriptor         Kind = "pool.json"
	PoolIDFile             Kind = "pool.id"
	PoolIDBechFile         Kind = "pool.id-bech"
	PoolCert               Kind = "pool.cert"
	PoolDeregCert          Kind = "pool.dereg-cert"
	PoolMetadata           Kind = "metadata.json"
	PoolExtendedMetadata   Kind = "extended-metadata.json"
	PoolAdditionalMetadata Kind = "additional-metadata.json"
	PoolItnSKey            Kind = "itn.skey"
	PoolItnVKey            Kind = "itn.vkey"
	PoolWitnessFile        Kind = "witness"
)

func init() {
	for k, info := range map[Kind]kindInfo{
		PoolDescriptor: {}, PoolIDFile: {}, PoolIDBechFile: {}, PoolCert: {}, PoolDeregCert: {},
		PoolMetadata: {}, PoolExtendedMetadata: {}, PoolAdditionalMetadata: {},
		PoolItnSKey: {secret: true}, PoolItnVKey: {}, PoolWitnessFile: {},
	} {
		kinds[k] = info
	}
}
