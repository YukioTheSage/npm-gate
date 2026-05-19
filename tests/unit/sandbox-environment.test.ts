import { describe, expect, test } from 'vitest';
import { createSandboxEnvironment } from '../../src/sandbox/sandbox-environment.js';

describe('sandbox environment', () => {
  test('removes publish tokens, cloud credentials, and ssh agent variables', async () => {
    const sandbox = await createSandboxEnvironment({
      cwd: process.cwd(),
      env: {
        NPM_TOKEN: 'secret',
        NODE_AUTH_TOKEN: 'secret',
        NPM_CONFIG__AUTH: 'secret',
        'NPM_CONFIG_//REGISTRY_NPMJS_ORG/:_AUTH_TOKEN': 'secret',
        GITHUB_TOKEN: 'secret',
        GITHUB_JOB_TOKEN: 'secret',
        ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'secret',
        GIT_ASKPASS: 'echo-secret',
        GIT_SSH_COMMAND: 'ssh -i secret',
        AWS_SECRET_ACCESS_KEY: 'secret',
        AWS_SESSION_TOKEN: 'secret',
        AZURE_CLIENT_SECRET: 'secret',
        GOOGLE_OAUTH_ACCESS_TOKEN: 'secret',
        SSH_AUTH_SOCK: '/tmp/agent',
        PATH: 'safe-path'
      }
    });

    expect(sandbox.env.NPM_TOKEN).toBeUndefined();
    expect(sandbox.env.NODE_AUTH_TOKEN).toBeUndefined();
    expect(sandbox.env.NPM_CONFIG__AUTH).toBeUndefined();
    expect(sandbox.env['NPM_CONFIG_//REGISTRY_NPMJS_ORG/:_AUTH_TOKEN']).toBeUndefined();
    expect(sandbox.env.GITHUB_TOKEN).toBeUndefined();
    expect(sandbox.env.GITHUB_JOB_TOKEN).toBeUndefined();
    expect(sandbox.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN).toBeUndefined();
    expect(sandbox.env.GIT_ASKPASS).toBeUndefined();
    expect(sandbox.env.GIT_SSH_COMMAND).toBeUndefined();
    expect(sandbox.env.AWS_SECRET_ACCESS_KEY).toBeUndefined();
    expect(sandbox.env.AWS_SESSION_TOKEN).toBeUndefined();
    expect(sandbox.env.AZURE_CLIENT_SECRET).toBeUndefined();
    expect(sandbox.env.GOOGLE_OAUTH_ACCESS_TOKEN).toBeUndefined();
    expect(sandbox.env.SSH_AUTH_SOCK).toBeUndefined();
    expect(sandbox.env.PATH).toBe('safe-path');
    expect(sandbox.env.HOME).toContain('npm-gate-home-');
    expect(sandbox.env.USERPROFILE).toBe(sandbox.env.HOME);
    expect(sandbox.limitations).toContain(
      'network allowlisting is not enforced by npm-gate on this platform'
    );
  });
});
