# claims-desk

Back office service of an insurer's claims department. Seals the documents
attached to a claim, signs decisions, and agrees a key with the reinsurer.

## Running

```
dotnet restore --locked-mode
dotnet build --no-restore -c Release
dotnet run --no-build -c Release -- --config config/claims-desk.json
```

Requires the .NET 10 SDK. On Linux the post-quantum classes need OpenSSL 3.5 or
newer.

## Layout

| Path                               | What lives there                            |
| ---------------------------------- | ------------------------------------------- |
| `Program.cs`                       | entry point                                  |
| `Crypto/DocumentCipher.cs`         | document AEAD                                |
| `Crypto/DeskIdentity.cs`           | the desk's classical keys                    |
| `Crypto/DecisionSigner.cs`         | signatures over decisions                    |
| `Crypto/ReinsurerLink.cs`          | key agreement with the reinsurer             |
| `Crypto/ArchiveSeal.cs`            | seals over closed claims                     |
| `Crypto/AssessorBundle.cs`         | bundles for assessors' tablets               |
| `Crypto/Windows/MachineKeys.cs`    | keys held by the Windows key store           |
| `Crypto/Access.cs`                 | reviewer passwords, callback codes, API keys |
| `Storage/DocumentStore.cs`         | document stores, resolved by config name     |

## Windows

On the department's Windows servers the machine keys live in the CNG key store.
`Crypto/Windows` compiles everywhere and runs only on Windows.

## Test material

`keys/` holds throwaway keys and a self-signed certificate used by the local
integration tests. They are not secret and are not used anywhere else.
