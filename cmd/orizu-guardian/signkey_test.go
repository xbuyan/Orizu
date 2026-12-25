package main

import (
	"bytes"
	"testing"
)

func TestAddSignKey_IsStable(t *testing.T) {
	kf := &keyFile{}
	first, err := addSignKey(kf)
	if err != nil {
		t.Fatal(err)
	}
	second, err := addSignKey(kf)
	if err != nil || !bytes.Equal(first, second) {
		t.Fatalf("key changed on second call: %v", err)
	}
}
