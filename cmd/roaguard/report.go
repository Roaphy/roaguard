// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"

	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/report/htmlreport"
	"github.com/Roaphy/roaguard/internal/report/jsonreport"
	"github.com/Roaphy/roaguard/internal/report/reportutil"
	"github.com/Roaphy/roaguard/internal/report/sarifreport"
)

type reportRenderer struct {
	marshal func(core.ScanResult) ([]byte, error)
}

func reportRendererFor(format string) (reportRenderer, bool) {
	switch format {
	case "json":
		return reportRenderer{marshal: jsonreport.Marshal}, true
	case "html":
		return reportRenderer{marshal: htmlreport.Marshal}, true
	case "sarif":
		return reportRenderer{marshal: sarifreport.Marshal}, true
	default:
		return reportRenderer{}, false
	}
}

// renderReport renders res in format and returns the canonical scan digest.
func renderReport(format string, res core.ScanResult) ([]byte, string, error) {
	renderer, ok := reportRendererFor(format)
	if !ok {
		return nil, "", fmt.Errorf("unsupported report format %q (want json, html, or sarif)", format)
	}
	data, err := renderer.marshal(res)
	if err != nil {
		return nil, "", fmt.Errorf("marshal %s report: %w", format, err)
	}
	digest, err := reportutil.Digest(res)
	if err != nil {
		return nil, "", err
	}
	if digest == "" {
		return nil, "", fmt.Errorf("report digest is missing")
	}
	return data, digest, nil
}
