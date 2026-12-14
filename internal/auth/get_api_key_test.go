package auth

import (
	"net/http"
	"testing"
)

func TestGetAPIKey(t *testing.T) {
	tests := []struct {
		name    string
		header  string // Authorization header value; empty means no header
		wantKey string
		wantErr string // expected error message; empty means no error
	}{
		{
			name:    "no authorization header",
			wantErr: ErrNoAuthHeaderIncluded.Error(),
		},
		{
			name:    "wrong scheme",
			header:  "Bearer abc123",
			wantErr: "malformed authorization header",
		},
		{
			name:    "no key after scheme",
			header:  "ApiKey",
			wantErr: "malformed authorization header",
		},
		{
			name:    "valid header",
			header:  "ApiKey abc123",
			wantKey: "abc123",
		},
		{
			name:    "extra space between scheme and key",
			header:  "ApiKey  abc123",
			wantErr: "malformed authorization header",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			headers := http.Header{}
			if tc.header != "" {
				headers.Set("Authorization", tc.header)
			}

			key, err := GetAPIKey(headers)

			gotErr := ""
			if err != nil {
				gotErr = err.Error()
			}

			if gotErr != tc.wantErr {
				t.Errorf("error: got %q, want %q", gotErr, tc.wantErr)
			}
			if key != tc.wantKey {
				t.Errorf("key: got %q, want %q", key, tc.wantKey)
			}
		})
	}
}
