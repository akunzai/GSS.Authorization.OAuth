# GSS.Authorization.OAuth — Agent Guidelines

OAuth 1.0 / OAuth 2.0 authorized `HttpClient`, friendly with `HttpClientFactory`. Published as 4 NuGet packages:
`GSS.Authorization.OAuth`, `GSS.Authorization.OAuth.HttpClient`, `GSS.Authorization.OAuth2`, `GSS.Authorization.OAuth2.HttpClient`.

## Commands

- Build: `dotnet build -c Release`
- Test (all): `dotnet test`
- Test (single): `dotnet test --filter "FullyQualifiedName~ClassName.MethodName" --ignore-exit-code 8`
- Coverage: `dotnet test --coverage --coverage-output-format cobertura`

## Pointers

- Domain glossary: `GLOSSARY.md`
- Domain docs consumer rules: `docs/agents/domain.md`
- Dependency policy: `docs/agents/dependencies.md`
- When filing or triaging an issue, read `docs/agents/issue-tracker.md`
- Triage labels: `docs/agents/triage-labels.md`
- Usage guide: `docs/usage.md`
- PR workflow and guidelines: `CONTRIBUTING.md`
- Release label validation: `.github/workflows/release-label.yml`
- Code style and analyzer rules: `.editorconfig`

## Architecture

- `OAuth.slnx` — solution file (slnx format, not `.sln`).
- `src/GSS.Authorization.OAuth{,2}` — core signer/authorizer (`netstandard2.0;netcoreapp3.1`).
- `src/GSS.Authorization.OAuth{,2}.HttpClient` — `DelegatingHandler` + `HttpClientFactory` integration; `ProjectReference`s the matching core lib above.
- `test/*.Tests` mirrors each `src` project 1:1, targets `net10.0`, uses xunit v3.
- `samples/` — runnable console samples, one per package.
