module github.com/rabbitstack/fibratus/internal/panoptic/enroll

go 1.26.12

replace github.com/rabbitstack/fibratus/internal/panoptic/client => ../native/client

require (
	github.com/rabbitstack/fibratus/internal/panoptic/client v0.0.0
	go.yaml.in/yaml/v3 v3.0.6
	golang.org/x/sys v0.51.0
	golang.org/x/term v0.49.0
)
