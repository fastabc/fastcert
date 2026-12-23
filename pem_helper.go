package fastcert

import "encoding/pem"

func pemDecode(data []byte) (*pem.Block, []byte) {
	return pem.Decode(data)
}
