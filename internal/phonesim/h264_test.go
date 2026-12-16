package phonesim

import (
	"bytes"
	"testing"
)

func TestSplitAccessUnits(t *testing.T) {
	sc := []byte{0, 0, 0, 1}
	sps := []byte{0x67, 0x64, 0x00, 0x1f, 0xAA}
	pps := []byte{0x68, 0xBB}
	idr := []byte{0x65, 0x88, 0x01}
	p1 := []byte{0x41, 0x9a, 0x02}
	var stream []byte
	for _, n := range [][]byte{sps, pps, idr, p1} {
		stream = append(append(stream, sc...), n...)
	}
	stream = append(stream, 0, 0, 1) // 3-byte start code
	stream = append(stream, 0x41, 0x9a, 0x03)

	cfg, aus, err := ParseAnnexB(stream)
	if err != nil {
		t.Fatal(err)
	}
	wantAVCC := []byte{1, 0x64, 0x00, 0x1f, 0xff, 0xe1, 0, 5, 0x67, 0x64, 0x00, 0x1f, 0xAA, 1, 0, 2, 0x68, 0xBB}
	if !bytes.Equal(cfg, wantAVCC) {
		t.Fatalf("avcC %x", cfg)
	}
	if len(aus) != 3 || !aus[0].Key || aus[1].Key || aus[2].Key {
		t.Fatalf("access units %+v", aus)
	}
	// Keyframe carries SPS/PPS in-band too, length-prefixed.
	want0 := []byte{0, 0, 0, 5, 0x67, 0x64, 0x00, 0x1f, 0xAA, 0, 0, 0, 2, 0x68, 0xBB, 0, 0, 0, 3, 0x65, 0x88, 0x01}
	if !bytes.Equal(aus[0].Data, want0) {
		t.Fatalf("au0 %x", aus[0].Data)
	}
	if !bytes.Equal(aus[2].Data, []byte{0, 0, 0, 3, 0x41, 0x9a, 0x03}) {
		t.Fatalf("au2 %x", aus[2].Data)
	}
}

func TestParseAnnexBNeedsParameterSets(t *testing.T) {
	if _, _, err := ParseAnnexB([]byte{0, 0, 0, 1, 0x65, 1}); err == nil {
		t.Fatal("stream without SPS/PPS must fail")
	}
}
