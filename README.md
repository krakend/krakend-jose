# krakend-jose

Validates and signs JSON Web Tokens (JWT), including fetching and caching the keys (JWK) used to verify them.

- **Powers:** [JWT validation](https://www.krakend.io/docs/authorization/jwt-validation/), [JWT signing](https://www.krakend.io/docs/authorization/jwt-signing/) in KrakenD Community Edition and Enterprise
- **Config namespaces:** `auth/validator`, `auth/signer`
- **Go module:** `github.com/krakend/krakend-jose/v3`

> [!NOTE]
> **Using KrakenD?** You don't need this repository. The component is already built into the KrakenD binary: configure it as the [documentation](https://www.krakend.io/docs/authorization/jwt-validation/) explains.

## For Go developers

This is a component for the [Lura Project](https://luraproject.org/), the open source framework KrakenD is built on. To use it in your own Lura-based gateway:

```bash
go get github.com/krakend/krakend-jose/v3
```

## Contributing

Bug reports and pull requests are welcome in this repository. For questions about using KrakenD, see the [documentation](https://www.krakend.io/docs/) or open an issue in [KrakenD CE](https://github.com/krakend/krakend-ce/issues).

## License

Apache 2.0. See [LICENSE](LICENSE).
