// Command phonesim plays the iPhone's role for testing the viewer without an
// iPhone: it pairs with a QR payload and streams an Annex-B H.264 file
// exactly as the broadcast extension would.
//
//	ffmpeg -f lavfi -i testsrc2=size=390x844:rate=30 -t 10 -c:v libx264 -bf 0 \
//	       -g 60 -x264-params slices=1 -pix_fmt yuv420p test.h264
//	phonesim -state sim.json -pair 'SB1:…' -h264 test.h264 -width 390 -height 844
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sync/atomic"
	"time"

	"github.com/jessehaemmerle/ios-screenshare/internal/phonesim"
	"github.com/jessehaemmerle/ios-screenshare/internal/proto"
)

type saved struct {
	Name    string            `json:"name"`
	Key     []byte            `json:"key"`
	Pairing *phonesim.Pairing `json:"pairing,omitempty"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "phonesim:", err)
		os.Exit(1)
	}
}

func run() error {
	statePath := flag.String("state", "phonesim.json", "simulator identity and pairing")
	qr := flag.String("pair", "", "pair using this QR payload (SB1:…)")
	name := flag.String("name", "Phonesim", "device name shown on the PC")
	file := flag.String("h264", "", "Annex-B H.264 file to stream (looped)")
	width := flag.Int("width", 390, "video width")
	height := flag.Int("height", 844, "video height")
	fps := flag.Int("fps", 30, "frames per second")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	var st saved
	if b, err := os.ReadFile(*statePath); err == nil {
		if err := json.Unmarshal(b, &st); err != nil {
			return err
		}
	}
	var phone *phonesim.Phone
	var err error
	if st.Key != nil {
		phone, err = phonesim.NewPhoneWithKey(*name, st.Key)
	} else {
		phone, err = phonesim.NewPhone(*name)
	}
	if err != nil {
		return err
	}
	st.Name, st.Key = *name, phone.PrivateKey()

	if *qr != "" {
		fmt.Println("Pairing … confirm on the PC. Fingerprint shown there must match the PC prompt.")
		pctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		st.Pairing, err = phone.Pair(pctx, *qr)
		cancel()
		if err != nil {
			return err
		}
		fmt.Println("Paired with", st.Pairing.PCName)
	}
	b, _ := json.MarshalIndent(st, "", "  ")
	if err := os.WriteFile(*statePath, b, 0o600); err != nil {
		return err
	}
	if *file == "" {
		return nil
	}
	if st.Pairing == nil {
		return errors.New("not paired: run with -pair first")
	}
	raw, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	avcc, aus, err := phonesim.ParseAnnexB(raw)
	if err != nil {
		return err
	}
	if !aus[0].Key {
		return errors.New("stream must start with an IDR frame")
	}
	cfg := proto.VideoConfig{Codec: proto.CodecH264, Width: uint16(*width), Height: uint16(*height), AVCC: avcc}
	var idx atomic.Int64
	start := time.Now()
	ts := func() uint64 { return uint64(time.Since(start).Microseconds()) }
	keyframe := func() proto.VideoFrame {
		idx.Store(1) // restart the GOP so following P-frames reference this IDR
		return proto.VideoFrame{Key: true, Orientation: 1, TimestampUS: ts(), Data: aus[0].Data}
	}
	s := phone.Stream(ctx, st.Pairing, phonesim.StreamOptions{Config: &cfg, Keyframe: keyframe})
	fmt.Printf("Streaming %d frames in a loop at %d fps. Ctrl+C to stop.\n", len(aus), *fps)
	tick := time.NewTicker(time.Second / time.Duration(*fps))
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
		i := idx.Add(1) - 1
		if i >= int64(len(aus)) {
			i = 0
			idx.Store(1)
		}
		s.Send(proto.VideoFrame{Key: aus[i].Key, Orientation: 1, TimestampUS: ts(), Data: aus[i].Data})
	}
}
