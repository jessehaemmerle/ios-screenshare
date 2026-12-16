package phonesim

import (
	"encoding/binary"
	"errors"
)

// AccessUnit is one encoded frame in AVCC (4-byte length-prefixed) format.
type AccessUnit struct {
	Key  bool
	Data []byte
}

// ParseAnnexB splits an Annex-B H.264 stream (one slice per frame, no
// B-frames, as produced by `ffmpeg -bf 0 -x264-params slices=1`) into AVCC
// access units and builds the avcC decoder configuration record.
func ParseAnnexB(b []byte) (avcc []byte, aus []AccessUnit, err error) {
	var sps, pps []byte
	var cur []byte
	key := false
	for _, nal := range splitNALs(b) {
		typ := nal[0] & 0x1f
		switch typ {
		case 7:
			if sps == nil {
				sps = nal
			}
		case 8:
			if pps == nil {
				pps = nal
			}
		case 9: // access unit delimiter: not needed in AVCC
			continue
		}
		cur = binary.BigEndian.AppendUint32(cur, uint32(len(nal)))
		cur = append(cur, nal...)
		if typ == 5 {
			key = true
		}
		if typ == 1 || typ == 5 { // one slice per frame: a VCL NAL ends the AU
			aus = append(aus, AccessUnit{Key: key, Data: cur})
			cur, key = nil, false
		}
	}
	if sps == nil || pps == nil || len(sps) < 4 {
		return nil, nil, errors.New("h264: stream lacks SPS/PPS")
	}
	avcc = []byte{1, sps[1], sps[2], sps[3], 0xff, 0xe1}
	avcc = binary.BigEndian.AppendUint16(avcc, uint16(len(sps)))
	avcc = append(avcc, sps...)
	avcc = append(avcc, 1)
	avcc = binary.BigEndian.AppendUint16(avcc, uint16(len(pps)))
	avcc = append(avcc, pps...)
	return avcc, aus, nil
}

func splitNALs(b []byte) [][]byte {
	var out [][]byte
	start := -1
	for i := 0; i+2 < len(b); {
		if b[i] == 0 && b[i+1] == 0 && b[i+2] == 1 {
			if start >= 0 {
				end := i
				for end > start && b[end-1] == 0 { // trailing zero of a 4-byte code
					end--
				}
				if end > start {
					out = append(out, b[start:end])
				}
			}
			i += 3
			start = i
			continue
		}
		i++
	}
	if start >= 0 && start < len(b) {
		out = append(out, b[start:])
	}
	return out
}
