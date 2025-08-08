# Interactive Brokers Web API TypeScript example

This is an example of how to use the Interactive Brokers Web API in TypeScript using Bun.

## Prerequisites

- Interactive Brokers account
- Allowed IBRK OAuth in account [link](https://ndcdyn.interactivebrokers.com/oauth/?action=OAUTH&loginType=1&clt=0#/configuration)
- Interactive Brokers OAuth API credentials

## Details

### IbkrOAuth

This class is responsible for everything related to the OAuth process. It is used to create the Live Session Token (LST) and then create the standard OAuth header for the API calls.

### IbkrClient

This class is responsible for everything related to the API calls. It adds the standard OAuth header and other requested headers.

To install dependencies:

```bash
bun install
```

To run example:

```bash
bun run index.ts
```

This project was created using `bun init` in bun v1.2.18. [Bun](https://bun.sh) is a fast all-in-one JavaScript runtime.
