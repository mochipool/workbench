package realsvc

// The variables of the KMS tests.
const (
	// KMSEndpoint is the KMS service: an emulator on loopback, or the public
	// endpoint of the key's region for a real account. STSEndpoint is the STS of an
	// emulator; KMSRole a role to assume there with a web identity.
	KMSEndpoint = "SPO_TEST_KMS_ENDPOINT"
	STSEndpoint = "SPO_TEST_STS_ENDPOINT"
	KMSRole     = "SPO_TEST_KMS_ROLE_ARN"
	// KMSKeyARN is the key to use. Without it the tests make keys, which they
	// refuse to do anywhere but at a loopback address.
	KMSKeyARN = "SPO_TEST_KMS_KEY_ARN"
	// The credentials for an emulator that checks them; without them an emulator
	// gets made-up ones. The AWS_* variables of the caller are used only at an
	// address that is not loopback (a real account), never for an emulator.
	KMSAccessKey    = "SPO_TEST_KMS_ACCESS_KEY"
	KMSSecretKey    = "SPO_TEST_KMS_SECRET_KEY"
	KMSSessionToken = "SPO_TEST_KMS_SESSION_TOKEN"
	// KMSNoDecrypt is a second session as "id,secret,token" whose policy has no
	// kms:Decrypt on the key.
	KMSNoDecrypt = "SPO_TEST_KMS_NODECRYPT"
)
