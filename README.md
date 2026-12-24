> **Z 系开源项目导航**：本项目属于 Z 系开源生态。项目入口 [zpascal.net/](https://zpascal.net/) · 能力与下载总览 [zpascal.net](https://zpascal.net/) · 桌面工作台 [Z-Studio](https://zpascal.net/zstudio.html) · 开源主页 [GitHub @PassByYou888](https://github.com/PassByYou888) · 问题反馈 [Issues](https://github.com/PassByYou888/FastMD5/issues)

## What is this

> **Development philosophy: human-centered, AI-assisted.** All of Lao Zhang's projects follow this principle: without AI, people can still competently take over and continue the existing development. For example, you can take a repository's code and carry on development completely independently of AI, relying on the source code, documentation and standard engineering workflows; AI is a force that accelerates development, not a barrier to taking over a project.

implementation of the MD5 high performance algorithm with delphi

---

## platform and architecture

processor architecture: x86,x64

supports platform: Win32,Win64


compatible: https and openssl

file support: greater than 4G

---

## Advantages and Tech details
The main advantage of this 64-bit version is that
it loads 64 bytes of hashed message into 8 64-bit registers
(RBP, R8, R9, R10, R11, R12, R13, R14) at the beginning,
to avoid excessive memory load operations
througout the routine.

To operate with 32-bit values store in higher bits
of a 64-bit register (bits 32-63) uses "Ror" by 32;
8 macro variables (M1-M8) are used to keep record
or corrent state of whether the register has been
Ror'ed or not.

It also has an ability to use Lea instruction instead
of two sequental Adds (uncomment UseLea=1), but it is
slower on Skylake processors. Also, Intel in the
Optimization Reference Maual discourages us of
Lea as a replacement of two adds, since it is slower
on the Atom processors.

MD5_Transform-x64 is released under a dual license,
and you may choose to use it under either the
Mozilla Public License 2.0 (MPL 2.1, available from
https://www.mozilla.org/en-US/MPL/2.0/) or the
GNU Lesser General Public License Version 3,
dated 29 June 2007 (LGPL 3, available from
https://www.gnu.org/licenses/lgpl.html).

MD5_Transform-x64 is based
on the following code by Peter Sawatzki.

The original notice by Peter Sawatzki follows.

---

## Usage delphi

```Delphi

FastMD5(@buff[0], length(buff));

```


delphi implementation by 600585@qq.com

https://github.com/PassByYou888/FastMD5/



2018-1-27

---

## Dependencies

- This repository is a standalone project and declares no mandatory dependency on other repositories in the family; toolchains, third-party components, models and other build/runtime requirements are described in the corresponding sections above.

---

## Technology Systems

Classified by source files:

- Core Library (S01)

---

## Code Statistics

- Code lines (non-empty, non-comment): 534
- Physical lines: 808
- Code files: 3
- Language breakdown: ASM 415 (77.7%); Pascal 119 (22.3%)
- Counting rules: code lines are non-empty, non-comment lines; binaries and form/project descriptor files are excluded.

---

## Hypothetical AI Regeneration Cost Estimate

> Note: This repository was not necessarily written entirely by AI; much of the code may be human-written. The figures below are only a hypothetical budget for regenerating the entire codebase with AI from scratch, not actual expenses. Based on December 2026 API list prices (1 USD ≈ 7.1 CNY), assuming daytime work (no DeepSeek off-peak discount) and, based on statistical estimates, an average of 3 or more failed attempts per project; here we conservatively assume 3 failures (1 success + 3 failed retries = 4 attempts in total), with 5x source tokens for input and 2x for output per attempt, excluding caching and Batch discounts.
>
> No project is conjured out of thin air: every project is built through repeated failures, setbacks, and retries, which is the normal way an AI agent develops software. Before agents and the AI era became mainstream, the author also frequently overturned his own designs and architectures; each overturn was a step forward, and each overturn meant starting over from scratch. Traces of this evolution can be seen in projects such as ZServer4D and in the path from ZNet to ZNetV2.

- Source size: about 6,182 tokens (estimated at 3.34 characters/token)
- Estimated token consumption: about 123,640 input tokens, about 49,456 output tokens
- DeepSeek (deepseek-v4-pro daytime): about ¥2.45 ($0.34)
- Claude (Claude Sonnet 5.5/5.6): about ¥5.27 ($0.74)
- GPT (GPT-6.2 Sol): about ¥5.27 ($0.74)

---

## 授权与法律风险自评清单

> 本清单为工程自评，不构成法律意见，也不构成权利无瑕疵担保；使用或分发前请阅读根 `LICENSE`、`THIRD_PARTY_NOTICES.md` 与 `LICENSES/`。

- **根许可**：LGPL-3.0-or-later（见根目录 `LICENSE`）；动态链接与静态链接义务不同，第三方组件保留其原许可。
- **源码再分发**：保留根 `LICENSE`、版权声明、源文件头归属与第三方许可提示；修改第三方文件须保留原声明并注明修改。
- **二进制与模型分发**：随包附带本仓库的许可与第三方声明；若 Release 附件包含第三方库/模型，按上游要求附带其许可全文与归属。
- **商业/闭源分发**：LGPL 允许在满足链接、源码提供与可替换性义务的前提下与专有程序组合；静态链接或修改库本身前须逐项核对义务。
- **专利与标准**：如涉及编解码、算法、模型或行业标准，仓库许可不授予专利许可，商业分发前自行做 FTO/专利评估。
- **无担保**：软件按“现状”提供，不附带适销性、特定用途适用性或不侵权担保，使用风险自担。
- **结论**：如不能接受上述任一残余风险，请先替换相关组件、取得授权或停止使用/分发。

## about author
fastMD5 assembler algorithm by Maxim Masiutin

https://github.com/maximmasiutin/MD5_Transform-x64
