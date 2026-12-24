//go:build fastcert_acme && fastcert_acme_localtest

package https

// Only the isolated Pebble acceptance binary is built with this second tag.
// Even there an explicit loopback IP, HTTPS and a separate CA file are required.
const allowLocalTestCA = true
