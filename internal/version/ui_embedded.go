// SPDX-License-Identifier: Apache-2.0

//go:build webui

package version

// UI is the embedded-console build marker: "embedded" in release builds that
// embed the M5b web console. CI must fail if a release binary reports "stub".
var UI = "embedded"
