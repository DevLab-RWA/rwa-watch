# Contributing

Before opening a pull request, run:

```
gofmt -l .
go mod tidy -diff
go vet ./...
go test -race ./...
make e2e
```

`gofmt` must print nothing. `make e2e` needs [Foundry](https://getfoundry.sh); it downloads rwa-platform-evm and the
contract libraries into `.deps`.

A new rule needs a test where it reports a change and a test where it must stay silent. To support another token design,
see [docs/adapters.md](docs/adapters.md).
