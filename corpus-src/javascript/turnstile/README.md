# turnstile

Admits ticket holders at a stadium: seals the admissions each lane records,
signs the tickets it reissues, and stamps the stub the visitor keeps.

## Running

```
npm ci
npm run build
npm start
```

Requires Node 24.7 or newer. Earlier releases have no ML-KEM or ML-DSA.

## Layout

| Path                    | What lives there                                   |
| ----------------------- | -------------------------------------------------- |
| `src/index.js`          | entry point                                        |
| `src/sealing.js`        | sealing of admission records                       |
| `src/lane.js`           | lane journals, resolved by config name             |
| `src/keys.js`           | ticket, club office and payment terminal keys      |
| `src/attest.js`         | signatures over the season's attendance record     |
| `src/uplink.js`         | key agreement with the league office               |
| `src/stub.js`           | the stamp on a ticket stub                         |
| `src/stub.min.js`       | the same module, minified for the lane displays    |
| `src/reference.js`      | references and sealed exports for the journal      |
| `src/staff.js`          | steward PINs                                       |
| `src/code.js`           | re-entry codes and lane tokens                     |
| `src/settings.js`       | the flat YAML subset the service reads             |

## The minified copy

The lane displays load `src/stub.min.js`, which is `src/stub.js` run through the
pinned terser and committed beside it. After changing the source, run
`npm run minify`. `npm run build` loads both modules and checks that they export
the same names and stamp and verify stubs the same way. It does not compare
bytes: terser picks its short names from the letters in the source, so renaming
a function changes them.

## Test material

`keys/` holds throwaway keys and a self-signed certificate for the local
integration tests. They are not secret and are not used anywhere else.
