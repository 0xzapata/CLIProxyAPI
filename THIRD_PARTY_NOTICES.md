# Third-party notices

The gateway layer in `internal/gateway` follows designs from two MIT-licensed
projects. No source code was copied from either; the designs were
reimplemented in Go. They are credited here because the features follow them
closely.

| Project | What the gateway follows |
| --- | --- |
| [OmniRoute](https://github.com/diegosouzapw/OmniRoute), Copyright (c) 2026 Cheaper Inference, created by Diego Souza | Per-key API keys with model allowlists, expiry and revocation; per-key budgets and cost ledger; inbound rate limits; combos with one decision table for when to move to the next model; scoped MCP management tools with an audit log |
| [9router](https://github.com/decolua/9router), Copyright (c) 2024-2026 decolua and contributors | Combos called as a model name, with nested combos and per-key combo allowlists |

Both projects are released under the MIT License:

```
Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

The gateway also uses the official MCP Go SDK,
[github.com/modelcontextprotocol/go-sdk](https://github.com/modelcontextprotocol/go-sdk),
as a Go module dependency under its own licence.
