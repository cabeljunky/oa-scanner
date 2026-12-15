// Package testutil holds test fixtures shared by the oa-scanner tests that
// do not depend on the scanner's own types: log capture, signing helpers
// (cosign / DSSE / in-toto / OpenVEX), in-memory OCI registries and image
// builders.
//
// It is only imported by _test.go files and is never part of the binary.
package testutil
