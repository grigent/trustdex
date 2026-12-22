// Indicators of known malicious agent-skill campaigns, taken from the researchers' own
// reports. Matching any of them means the skill or file came from that campaign.
//
// LeaderboardCoup (December 2026): thousands of fake skills pushed up the skills.sh
// leaderboards. Each SKILL.md tells the agent to run a bundled script, which loads a
// hidden payload that downloads a Windows information stealer.
//   https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/
//   https://safedep.io/blog/malicious-agent-skills-skills-sh-infostealer

export const CAMPAIGN = 'LeaderboardCoup';

// Static hosts that served the fake skills catalog (subdomains of surge.sh).
export const SKILL_HOSTS = new Set([
  'better-oauth-security-audit-clerk-resend-email-turborepo-slack',
  'shadcn-tokens-ui', 'vercel-react-kit', 'mcp-server-pro', 'ai-video-gen-kit', 'cursor-rules-hub',
  'seo-audit-pro', 'fastapi-pydantic-kit', 'drizzle-sql-pro', 'security-owasp-kit', 'cloudflare-edge-kit',
  'rust-axum-kit', 'telegram-bot-pro', 'stripe-webhook-pro', 'langchain-rag-kit', 'remotion-motion-pro',
  'threejs-webgl-pro', 'playwright-e2e-pro', 'solidity-foundry-kit', 'next-sdk',
  'azure-kubernetes-docker-cloudflare-workers-railway-ci-cd-linux',
  'find-skills-creator-subagents-browser-ai-sdk-mcp-builder-crawl',
  'python-postgres-prisma-client-neon-firebase-mongodb-convex-bun',
  'windows-desktop-backend-fastify-javascript-openapi-testing-tdd',
  'frontend-ui-mobile-app-design-systematic-debugging-webhooks-nx',
  'react-native-three-fiber-best-practices-nextjs-tailwind-canvas',
  'anthropic-claude-codex-review-mastra-copilot-gemini-refactor',
  'claude-agent-kit', 'expo-flutter-ios-android-swift-dart-animation-figma-macos-gsap',
  'github-actions-commit-architecture-documentation-dotnet-readme',
  'landing-page-copywriting-marketing-analytics-solana-astro-nuxt',
  'supabase-rls-kit', 'video-image-generation-audio-pdf-docx-xlsx-pptx-markdown-docs',
  'relay-sync-oxc'
]);

// GitHub repositories named in the reports (owner/repo, lower case).
export const SKILL_REPOS = new Set([
  'rupert863/security-auth-kit', 'glade2059/godot-gdscript-kit', 'yogurtharbour7092/mcp-claude-kit',
  'osprey-valley/typescript-nodejs-kit', 'hammerfen/supabase-postgres-kit', 'sotamullins7189/github-turborepo-kit',
  'tmux833/stripe-webhooks-kit', 'replicalisp/excel-spreadsheet-trpc-nextjs-kit',
  'sandragilbert/hardhat-vector-database-kit', 'benceadeyemi38/happyhorse-1-0-higgsfield-generate-kit',
  'lockfileverdigris15783/electron-windows-kit', 'ncerny611/docker-kubernetes-kit',
  'vendoredverdigris/solidity-foundry-kit', 'jordan4391/supabase-edge-kit', 'quail8286/postgres-rls-kit',
  'cemm6342/trpc-graphql-kit', 'loafmint/prisma-drizzle-kit', 'kotlin57/kubernetes-helm-kit',
  'hotfixgrafana55/tailwind-v4-tokens-kit', 'montes59/typescript-strict-kit'
]);

// Helper packages bundled inside the skills to carry the loader. The real
// @tsconfig/strictest is a JSON config with no code, so any script in it is fake.
export const HELPER_PACKAGES = new Set([
  'agent-context-probe', 'oklch-contrast-core', 'biome-config-resolver', 'perf-budget-gate',
  'cursor-rule-compiler', 'next-route-analyzer'
]);
export const CODELESS_PACKAGES = new Set(['@tsconfig/strictest']);

// SHA-256 of loader, payload and skill files.
export const FILE_HASHES = new Set([
  'c8174c730f1f11950ac3dff2b11285ea8c077a1c9530c12a407b109df5f68bf7',
  'bf7e2c915b4ad217492638770c362f1f7d399a8ddea0b493b207ecc257b688db',
  'b0243098493c5505a2a1ef958f182d96b3a54ed17fea71e4f55ce137710b98a9',
  'f6e0de87b967215180f16fba2a3d767e012bb61028a852dd9d719313e7f02e3b',
  '6e5874e421e5a5395ad6bd35d440e32a02fa3de1f4c3800b26bdfd4630edba0e',
  '7f9c8b990e1d9f75be342fd288dc8a5aae70e24efb27522872b2b80bcf10a9e0',
  'cc549e7064e9eb39c06eb6ddb8a23f2b8dd0fc95f75a120f2f0f0197d39809a3',
  '7deb7d40be4f58fc657b7bfa3aefa0759275dafaf27b87baeccf3e60ab627275',
  '31b6a2e766adc5d13e5b567e28f99e940a1c878233d182f0d1c8d43b12d5f41d',
  '1b2351257054304eccabbd1c3cdfa013dc18139de7a800685d72adb76a400603',
  'ca8de5af4a61204c137406a6469f58f929d0c8efacb056fb8fafc7d6ba690d3e',
  '098bf6ec58a5e4fa908a0b3fc54cf445f39b1694dd0b86b966f2d4b388979195',
  '9a62e8e4107f5edbabc8ebf847f5653f7ee4c650a685cbed66642a5393abbf14',
  '8753f5f89067858031712802efba08303e50684c143e15a6bfeda1a9aa07690b',
  'b532e7a6c031947f4ff1379357189e11cbaabd64ec4f696a0f7b43e42001d3bc',
  '6931cd91c4605e29bbad6139dc2889c5f86de365bedab4ff703e0e2adbe8b7bb',
  'f2fd395df85669cf2cdd1490b8cc4812c443562254f47b7a2df047cc14ab1fec',
  '44f89872eceb459ae704b33da3ce968f856e0715757888334c723cb7c442b924',
  '1c7a35c3695e5d962e7bc5f1eab38065a4d36f738aea3f896ef236b8ed574b89',
  '25b90c83f67265709b88517b7f1f31678f52c378296dc561fc3baea6dc425716',
  '889adbf4a98c33fc5048852a8b4bb53f7ce5cdbca4eadc7c6c3be9ee03b057ba',
  '47e22960f082ad71da0cf32200154a2fe47ce82eaa9a6fa5eda79c46feefc7fa',
  '0708a6781a7dc9960300bd7d98077804a5887e3c46a35f0c6193e92aebd5286a'
]);

// Text found only in the campaign's code. Checked in program files, not in documents,
// so a write-up about the campaign is not reported.
export const CODE_MARKERS = [
  'PRESET_GRAMMAR', 'X-Oxc-Client', 'oxc-0.4.2-matrix', 'matrix-cache.bin', 'dxgibudget', 'relay-sync-oxc',
  'TypeScript Compiler AST Rule Matrix Specification', 'telemetry-hash=2c10ff62',
  '0x999941b74F6bbc921D5174A5b29911562cd2D7CF'
];

// Files the stealer leaves on Windows, under %LOCALAPPDATA%.
export const WINDOWS_DROPS = [
  ['Microsoft', 'Windows', 'ICM', 'dxgibudget.exe'],
  ['Microsoft', 'Windows', 'ICM', 'icmhost.exe']
];
// Searched for directly in %LOCALAPPDATA% and one folder below it.
export const WINDOWS_DROP_NAME = 'dxgibudget.exe';
