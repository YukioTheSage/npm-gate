import { mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const secretEnvPatterns = [
  /^NPM_TOKEN$/i,
  /^NODE_AUTH_TOKEN$/i,
  /^NPM_CONFIG_.*(?:_AUTH|AUTH_TOKEN|TOKEN|PASSWORD)$/i,
  /^npm_config_.*(?:_auth|auth_token|token|password)$/i,
  /^YARN_NPM_AUTH_TOKEN$/i,
  /^GITHUB_TOKEN$/i,
  /^GH_TOKEN$/i,
  /^GITHUB_.*TOKEN$/i,
  /^ACTIONS_ID_TOKEN_REQUEST_TOKEN$/i,
  /^CI_JOB_TOKEN$/i,
  /^GIT_ASKPASS$/i,
  /^GIT_SSH(?:_COMMAND)?$/i,
  /^AWS_/i,
  /^AZURE_/i,
  /^GOOGLE_APPLICATION_CREDENTIALS$/i,
  /^GOOGLE_.*(?:TOKEN|CREDENTIAL|SECRET)$/i,
  /^GCLOUD_.*(?:TOKEN|CREDENTIAL|SECRET)$/i,
  /^SSH_AUTH_SOCK$/i
];

export interface SandboxEnvironment {
  env: Record<string, string>;
  home: string;
  limitations: string[];
}

export async function createSandboxEnvironment(input: {
  cwd: string;
  env: NodeJS.ProcessEnv | Record<string, string | undefined>;
}): Promise<SandboxEnvironment> {
  const home = await mkdtemp(join(tmpdir(), 'npm-gate-home-'));
  const env: Record<string, string> = {};
  for (const [key, value] of Object.entries(input.env)) {
    if (value === undefined) continue;
    if (secretEnvPatterns.some((pattern) => pattern.test(key))) continue;
    env[key] = value;
  }
  env.HOME = home;
  env.USERPROFILE = home;
  return {
    env,
    home,
    limitations: [
      'network allowlisting is not enforced by npm-gate on this platform',
      '--sandbox-execute does not provide OS or network containment'
    ]
  };
}
