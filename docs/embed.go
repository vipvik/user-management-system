package docs

import _ "embed"

// OpenAPI is served by the API at /openapi.yaml.
//
//go:embed openapi.yaml
var OpenAPI []byte
