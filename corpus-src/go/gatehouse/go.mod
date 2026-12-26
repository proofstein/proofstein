module github.com/proofstein/gatehouse

go 1.24.0

require golang.org/x/crypto v0.45.0

require golang.org/x/sys v0.38.0 // indirect

// Kept for the badge printer firmware tool on the `printer` branch. Nothing on
// main imports it.
require github.com/cloudflare/circl v1.6.1 //@PS go2-dep-circl|github.com/cloudflare/circl|5|algorithm|declared crypto dependency (provides post-quantum KEMs and signatures); never imported by the service
