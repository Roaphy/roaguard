// SPDX-License-Identifier: Apache-2.0

package core

import "testing"

func TestCombineStatusesPrecedence(t *testing.T) {
	tests := []struct {
		name string
		in   []Status
		want Status
	}{
		{name: "empty yields error", in: nil, want: StatusError},
		{name: "pass only", in: []Status{StatusPass, StatusPass}, want: StatusPass},
		{name: "fail beats pass", in: []Status{StatusPass, StatusFail}, want: StatusFail},
		{name: "manual beats fail and pass", in: []Status{StatusPass, StatusFail, StatusManual}, want: StatusManual},
		{name: "error beats manual fail pass", in: []Status{StatusPass, StatusFail, StatusManual, StatusError}, want: StatusError},
		{name: "skipped beats everything", in: []Status{StatusPass, StatusFail, StatusManual, StatusError, StatusSkipped}, want: StatusSkipped},
		{name: "unknown status treated as error", in: []Status{StatusPass, Status("MAYBE")}, want: StatusError},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := CombineStatuses(tc.in...); got != tc.want {
				t.Fatalf("CombineStatuses(%v) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestEnforceInvariants(t *testing.T) {
	tests := []struct {
		name       string
		kind       CheckKind
		status     Status
		positive   bool
		errClass   ErrorClass
		reason     string
		wantStatus Status
		wantErr    ErrorClass
		wantLabel  string
	}{
		{
			name:       "pass with positive evidence stays pass",
			kind:       KindConfig,
			status:     StatusPass,
			positive:   true,
			wantStatus: StatusPass,
		},
		{
			name:       "pass without positive evidence becomes error",
			kind:       KindConfig,
			status:     StatusPass,
			positive:   false,
			wantStatus: StatusError,
			wantErr:    ErrEmptyRequiredResult,
		},
		{
			name:       "error class overrides pass",
			kind:       KindConfig,
			status:     StatusPass,
			positive:   true,
			errClass:   ErrPermissionDenied,
			reason:     "access denied",
			wantStatus: StatusError,
			wantErr:    ErrPermissionDenied,
		},
		{
			name:       "advisory fail coerced to manual with label",
			kind:       KindAdvisory,
			status:     StatusFail,
			positive:   true,
			wantStatus: StatusManual,
			wantLabel:  AdvisoryLabel,
		},
		{
			name:       "advisory pass keeps label",
			kind:       KindAdvisory,
			status:     StatusPass,
			positive:   true,
			wantStatus: StatusPass,
			wantLabel:  AdvisoryLabel,
		},
		{
			name:       "lifecycle fail allowed",
			kind:       KindLifecycle,
			status:     StatusFail,
			positive:   true,
			wantStatus: StatusFail,
		},
		{
			name:       "invalid status becomes error",
			kind:       KindConfig,
			status:     Status("BOGUS"),
			positive:   true,
			wantStatus: StatusError,
			wantErr:    ErrEvaluation,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotStatus, gotErr, _, gotLabel := EnforceInvariants(tc.kind, tc.status, tc.positive, tc.errClass, tc.reason)
			if gotStatus != tc.wantStatus {
				t.Fatalf("status = %q, want %q", gotStatus, tc.wantStatus)
			}
			if gotErr != tc.wantErr {
				t.Fatalf("errClass = %q, want %q", gotErr, tc.wantErr)
			}
			if gotLabel != tc.wantLabel {
				t.Fatalf("label = %q, want %q", gotLabel, tc.wantLabel)
			}
		})
	}
}
