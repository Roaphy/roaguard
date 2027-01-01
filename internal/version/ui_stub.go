// SPDX-License-Identifier: Apache-2.0

//go:build !webui

package version

// UI is the embedded-console build marker: "stub" unless built with -tags webui.
var UI = "stub"
