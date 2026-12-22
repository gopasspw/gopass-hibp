## 1.18.2

- Bump dependencies to gopass release v1.18.2

## 1.18.0

- Bump dependencies to gopass release v1.18.0

## 1.17.8

- Bump dependencies to gopass release v1.17.8

## 1.17.7

- Bump dependencies to gopass release v1.17.7

## 1.17.6

- Bump dependencies to gopass release v1.17.6

## 1.17.5

- Bump dependencies to gopass release v1.17.5

## 1.17.4

- Bump dependencies to gopass release v1.17.4

## 1.17.3

- Bump dependencies to gopass release v1.17.3

## 1.17.2

- Bump dependencies to gopass release v1.17.2

## unreleased

- Use the HIBP client from `gopass/pkg/hibp` instead of a local copy, removing
  the module dependency cycle.
- Deprecate and hide the `dump` and `merge` commands working on local HIBP
  dump files. They are kept for users that still have (possibly manually
  curated) local dumps around, but will be removed in a future release.
  Use the `download` command (which uses the same approach as the official
  .NET PwnedPasswords downloader) to obtain a fresh dump instead.
- Drop sevenzip support and the dead `github.com/kjk/lzmadec` dependency.

## 1.17.0

- Bump dependencies to gopass release v1.17.0

## 1.16.1

- Bump dependencies to gopass release v1.16.1

## 1.16.0

- Bump dependencies to gopass release v1.16.0

## 1.15.18

- Bump dependencies to gopass release v1.15.18

## 1.15.17

- Bump dependencies to gopass release v1.15.17

## 1.15.16

- Bump dependencies to gopass release v1.15.16

## 1.15.15

- Bump dependencies to gopass release v1.15.15

## 1.15.14

- Bump dependencies to gopass release v1.15.14

## 1.15.13

- Bump dependencies to gopass release v1.15.13

## 1.15.13

- Bump dependencies to gopass release v1.15.13

## 1.15.12

- Bump dependencies to gopass release v1.15.12

## 1.15.11

- Bump dependencies to gopass release v1.15.11

## 1.15.10

- Bump dependencies to gopass release v1.15.10

## 1.15.9

- Bump dependencies to gopass release v1.15.9

## 1.15.9

- Bump dependencies to gopass release v1.15.9

## 1.15.8

- Bump dependencies to gopass release v1.15.8

## 1.15.7

- Bump dependencies to gopass release v1.15.7

## 1.15.6

- Bump dependencies to gopass release v1.15.6

## 1.15.6

- Bump dependencies to gopass release v1.15.6

## 1.15.5

- Bump dependencies to gopass release v1.15.5

## 1.15.5

- Bump dependencies to gopass release v1.15.5

## 1.15.4

- Bump dependencies to gopass release v1.15.4

## 1.15.3

- Bump dependencies to gopass release v1.15.3

## 1.15.2
- Bump dependencies to gopass release v1.15.2

## 1.14.5

Bump dependencies

## 1.12.0

Depend on gopass 1.12.0.

## 0.0.1

Initial release.
