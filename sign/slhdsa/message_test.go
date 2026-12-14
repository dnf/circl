package slhdsa

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/cloudflare/circl/internal/test"
	"github.com/cloudflare/circl/xof"
)

func TestPreHashShakeMatchesXof(t *testing.T) {
	for _, v := range []struct {
		name  string
		shake func() *PreHash
		id    xof.ID
		size  int
		oid   byte
	}{
		{"SHAKE128", NewPreHashWithShake128, xof.SHAKE128, 32, 11},
		{"SHAKE256", NewPreHashWithShake256, xof.SHAKE256, 64, 12},
	} {
		t.Run(v.name, func(t *testing.T) {
			got := v.shake()
			// The construction NewPreHashWithXof used before its removal.
			want := &PreHash{v.id.New(), v.size, v.oid}
			var err error

			// Two rounds check that BuildMessage resets the state.
			for round := range 2 {
				for _, n := range []int{0, 1, 135, 136, 167, 168, 169, 1000} {
					data := bytes.Repeat([]byte{byte(n + round)}, n)
					_, err = got.Write(data)
					test.CheckNoErr(t, err, "Write failed")
					_, err = want.Write(data)
					test.CheckNoErr(t, err, "Write failed")

					gotMsg, err := got.BuildMessage()
					test.CheckNoErr(t, err, "BuildMessage failed")
					wantMsg, err := want.BuildMessage()
					test.CheckNoErr(t, err, "BuildMessage failed")

					if !bytes.Equal(gotMsg.msg, wantMsg.msg) ||
						gotMsg.isPreHash != wantMsg.isPreHash {
						test.ReportError(t, gotMsg.msg, wantMsg.msg,
							fmt.Sprintf("round %v, length %v", round, n))
					}
				}
			}
		})
	}
}
