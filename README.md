# Paseto

[![CircleCI](https://circleci.com/gh/Ianleeclark/Paseto/tree/master.svg?style=svg)](https://circleci.com/gh/Ianleeclark/Paseto/tree/master)
[![Hex.pm](https://img.shields.io/hexpm/v/paseto.svg)](https://hex.pm/packages/paseto)

This repository houses an Elixir implementation of [Paseto](https://github.com/paragonie/paseto).

## Installation

This library has the following system requirements:

1. [Erlang](https://www.erlang.org) ~> v20.1  
   The first Erlang version to introduce `crypto:sign/5`
1. [Elixir](https://elixir-lang.org) ~> v1.13
1. [OpenSSL](https://www.openssl.org) ~> v1.1  
   Provides XChaCha-Poly1305 used for V2.Local Paseto
1. [libsodium](https://github.com/jedisct1/libsodium) ~> v1.0.13  
   Cryptography used in Paseto

Use the traditional methods to install Erlang, Elixir, and OpenSSL.

### Set up libsodium

You can install [libsodium](https://libsodium.org) with one of the following methods:

```bash
# Installing on FreeBSD
$ cd /usr/ports/security/libsodium/ && make install clean

# Installing on Ubuntu
$ sudo apt install libsodium-dev

# Installing on Fedora
$ dnf install libsodium-devel

# Redhat & Cent OS
$ yum install libsodium-devel

# Installing on OSX
$ brew install libsodium
```

> 💡 If you're on macOS using libsodium from Homebrew you might need to configure your C compiler to find libsodium:
>
> ```shell
> libsodium_path="$(brew --prefix libsodium)"
>
> export C_INCLUDE_PATH="$libsodium_path/include:$C_INCLUDE_PATH"
> export LIBRARY_PATH="$libsodium_path/lib:$LIBRARY_PATH"
> ```

Add `paseto` as a dependency in `mix.exs`:

```elixir
def deps do
  [
    {:paseto, "~> 1.5.0"}
  ]
end
```

## Usage

### Generate a token

Generate a key pair with [`libsalty2`](https://github.com/Ianleeclark/libsalty2):

```elixir
{:ok, public_key, secret_key} = Salty.Sign.Ed25519.keypair()
keypair = {public_key, secret_key}
```

Then, use it to generate a token:

```elixir
iex> token = Paseto.generate_token("v2", "public", "This is a test message", keypair)
"v2.public.VGhpcyBpcyBhIHRlc3QgbWVzc2FnZSe-sJyD2x_fCDGEUKDcvjU9y3jRHxD4iEJ8iQwwfMUq5jUR47J15uPbgyOmBkQCxNDydR0yV1iBR-GPpyE-NQw"
```

> PS.: If you're confused about how to serialize the above keys, you can use
> functions from the [`Base`](https://hexdocs.pm/elixir/Base.html) module:
>
> ```elixir
> iex> {:ok, pk, sk} = Salty.Sign.Ed25519.keypair()
> iex> pk |> Base.encode16(case: :lower)
> "a17c258ffdd864b3614bd445465ff96e0b16e8509e28e7ba60734f7c433ab7e8"
> ```

### Parse a token

Use `Paseto.parse_token/2` with a token and a key pair:

```elixir
iex> token = "v2.public.VGhpcyBpcyBhIHRlc3QgbWVzc2FnZSe-sJyD2x_fCDGEUKDcvjU9y3jRHxD4iEJ8iQwwfMUq5jUR47J15uPbgyOmBkQCxNDydR0yV1iBR-GPpyE-NQw"
iex> Paseto.parse_token(token, keypair)
{:ok,
  %Paseto.Token{
    footer: nil,
    payload: "This is a test message",
    purpose: "public",
    version: "v2"
  }}
```

More info can be found in the [HexDocs](https://hexdocs.pm/paseto).

Also, check out some of my other libraries:

- [github.com/ianleeclark/paseto_plug](https://github.com/ianleeclark/paseto_plug)
- [github.com/ueberauth/guardian_paseto](https://github.com/ueberauth/guardian_paseto)

## What is Paseto?

From the Paseto spec itself:

> Paseto (Platform-Agnostic SEcurity TOkens) is a specification and reference
> implementation for secure stateless tokens.

Please refer to the [Paseto spec](https://github.com/paseto-standard/paseto-spec) for more info.

## License

[BSD-3-Clause](LICENSE)
