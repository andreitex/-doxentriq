//go:build !linux

package main

import "errors"

func collect() (authority, observation, error) {
	return authority{}, observation{}, errors.New("engine isolation observation requires Linux")
}
