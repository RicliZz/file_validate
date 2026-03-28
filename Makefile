gen:
	@protoc --proto_path=grpc \
         --go_out=paths=source_relative:./internal/gen \
         --go-grpc_out=paths=source_relative:./internal/gen validateFile.proto