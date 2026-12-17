module agentrail.dev/cel-spike

go 1.27.4

require (
	agentrail.dev/cel-wasm v0.0.0
	cel.dev/cel-go v0.32.0
	cel.dev/expr v0.26.0
	google.golang.org/protobuf v1.36.10
)

require (
	github.com/antlr4-go/antlr/v4 v4.13.1 // indirect
	go.yaml.in/yaml/v3 v3.0.4 // indirect
	golang.org/x/exp v0.0.0-20240823005443-9b4947da3948 // indirect
	golang.org/x/text v0.22.0 // indirect
	google.golang.org/genproto/googleapis/api v0.0.0-20240826202546-f6391c0de4c7 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20240826202546-f6391c0de4c7 // indirect
)

replace agentrail.dev/cel-wasm => ../../../go/cel-wasm
