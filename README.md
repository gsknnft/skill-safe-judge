# @gsknnft/skill-safe-judge

Optional semantic judge layer for `@gsknnft/skill-safe`.

The static scanner remains deterministic and dependency-light. This package
adds contracts and adapters for local or private LLM judges that can classify
intent that regex rules cannot reliably catch.

## Use

```ts
import { buildJudgeInput, buildJudgePrompt } from "@gsknnft/skill-safe-judge";
import { sanitizeSkillMarkdown } from "@gsknnft/skill-safe";

const scan = sanitizeSkillMarkdown(markdown);
const input = buildJudgeInput({ markdown, scan });
const prompt = buildJudgePrompt(input);
```

Adapters should prefer local/private endpoints such as Ollama, llama.cpp, vLLM,
WorkLab, or Campus. This package does not call any model unless an adapter is
explicitly invoked by the host application.

