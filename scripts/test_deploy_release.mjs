import test from 'node:test';
import assert from 'node:assert/strict';
import { parseRustyDeploySpec } from './deploy_release.mjs';
import { deployRustyArtifact } from './deploy_release.mjs';
import { fetchRustyDeployConfig } from './fetch_deploy_config.mjs';
import { kamalImageConfig, verifyLiveRelease } from './deploy_release.mjs';

test('live release accepts configured browser discovery and signed-request preflight', async () => {
  const artifact = { sourceSha: 'a'.repeat(40), binarySha256: 'b'.repeat(64), readers: {} };
  const origin = 'https://identity.example';
  const calls = [];
  const fetcher = async (url, init) => {
    calls.push([url, init]);
    if (url.endsWith('/health')) return Response.json({ status: 'ok', buildSha: artifact.sourceSha, artifactSha256: artifact.binarySha256 });
    return new Response(null, { headers: { 'access-control-allow-origin': origin,
      'access-control-allow-methods': 'GET,POST,PUT', 'access-control-allow-headers': 'authorization,content-type,x-rusty-identity-proof' } });
  };
  await verifyLiveRelease('https://rusty.example', artifact, fetcher, [origin]);
  assert.ok(calls.some(([url, init]) => url.endsWith('/.well-known/mesh-lighthouse') && init.headers.Origin === origin));
  assert.ok(calls.some(([, init]) => init.method === 'OPTIONS' && init.headers['Access-Control-Request-Method'] === 'PUT'));
  await assert.rejects(verifyLiveRelease('https://rusty.example', artifact, async (url, init) => {
    if (url.endsWith('/health')) return fetcher(url, init);
    return new Response(null);
  }, [origin]), /Browser origin unavailable/);
  await assert.rejects(verifyLiveRelease('https://rusty.example', artifact, async (url, init) => {
    if (init.method !== 'OPTIONS') return fetcher(url, init);
    return new Response(null, { headers: { 'access-control-allow-origin': origin,
      'access-control-allow-methods': 'GET,POST,PUT', 'access-control-allow-headers': 'content-type' } });
  }, [origin]), /Browser proof headers unavailable/);
});

test('hosted relay rollout checks the advertised origin and browser probe', async () => {
  const origin = 'https://rusty.example';
  const browserOrigin = 'https://tincanban.example';
  const artifact = { sourceSha: 'a'.repeat(40), binarySha256: 'b'.repeat(64), readers: {} };
  let probeStatus = 200;
  const headers = { 'access-control-allow-origin': browserOrigin, 'access-control-allow-methods': 'GET,PUT',
    'access-control-allow-headers': 'authorization,content-type,x-rusty-identity-proof' };
  const fetcher = async url => {
    if (url.endsWith('/health')) return Response.json({ status: 'ok', buildSha: artifact.sourceSha, artifactSha256: artifact.binarySha256 });
    if (url.endsWith('/.well-known/mesh-lighthouse')) {
      return Response.json({ capabilities: { irohRelay: { version: 1, url: origin } } }, { headers });
    }
    if (url.endsWith('/ping')) return new Response(null, { status: probeStatus, headers });
    return new Response(null, { headers });
  };
  await verifyLiveRelease(origin, artifact, fetcher, [browserOrigin], true);
  probeStatus = 502;
  await assert.rejects(verifyLiveRelease(origin, artifact, fetcher, [browserOrigin], true), /Relay probe unavailable/);
});

test('deployment config parser is exported from the release adapter', () => {
  const spec = {
    kind: 'kamal',
    directory: '.release-config/hetzner_playground',
    configFile: 'config/deploy.mesh-lighthouse.yml',
    configSha: 'a'.repeat(40),
    server: 'rusty.example',
    origin: 'https://rusty.example',
  };
  assert.deepEqual(parseRustyDeploySpec(JSON.stringify(spec)), spec);
});

test('pinned deploy config adapter loads release spec parser', () => {
  assert.equal(typeof fetchRustyDeployConfig, 'function');
});

const configRepository = 'https://github.com/bobishh/hetzner_kamal';
const configTransport = 'git@github.com:bobishh/hetzner_kamal.git';

function configFetchFixture({ fail = false, received = 'a'.repeat(40), credentials = true } = {}) {
  const calls = [];
  const pin = { repository: configRepository, commit: 'a'.repeat(40) };
  const spec = JSON.stringify({ kind: 'kamal', directory: '.release-config/hetzner_playground',
    configFile: 'config/deploy.mesh-lighthouse.yml', configSha: pin.commit,
    server: 'rusty.example', origin: 'https://rusty.example' });
  const ports = { pin, workspace: '/release-test', exists: () => false,
    keyFile: credentials ? '/private/config-key' : undefined,
    knownHostsFile: credentials ? '/private/config-hosts' : undefined,
    run: (command, args, options) => {
      assert.equal(command, 'git');
      assert.deepEqual(args.slice(0, 4), ['-c', 'core.hooksPath=/dev/null', '-c', 'protocol.file.allow=never']);
      assert.equal(options.env.GIT_CONFIG_NOSYSTEM, '1');
      assert.equal(options.env.GIT_CONFIG_GLOBAL, '/dev/null');
      assert.equal(options.env.GIT_TERMINAL_PROMPT, '0');
      assert.match(options.env.GIT_SSH_COMMAND, /IdentitiesOnly=yes/);
      assert.match(options.env.GIT_SSH_COMMAND, /StrictHostKeyChecking=yes/);
      calls.push(args);
      if (args.includes('fetch')) {
        assert.equal(args.at(-2), configTransport);
        assert.equal(args.at(-1), pin.commit);
        if (fail) throw new Error('GitHub unavailable');
      }
      return args.includes('rev-parse') ? `${received}\n` : '';
    } };
  return { calls, fetch: () => fetchRustyDeployConfig(spec, ports) };
}

test('Given the pinned private GitHub source, when fetching configuration, then use its read-only key and verify the exact commit before checkout', () => {
  const fixture = configFetchFixture();
  assert.equal(fixture.fetch(), '/release-test/.release-config/hetzner_playground');
  assert.deepEqual(fixture.calls.filter(args => args.includes('fetch')).map(args => args.at(-2)), [configTransport]);
  assert.ok(fixture.calls.findIndex(args => args.includes('rev-parse')) < fixture.calls.findIndex(args => args.includes('checkout')));
});

test('Given absent configuration credentials, when fetching, then reject before starting Git', () => {
  const fixture = configFetchFixture({ credentials: false });
  assert.throws(fixture.fetch, /configuration SSH credentials/);
  assert.deepEqual(fixture.calls, []);
});

test('Given a different received commit, when fetching configuration, then reject without checkout', () => {
  const fixture = configFetchFixture({ received: 'b'.repeat(40) });
  assert.throws(fixture.fetch, /differs from the captured commit/);
  assert.ok(!fixture.calls.some(args => args.includes('checkout')));
});

test('Given GitHub transport fails, when fetching configuration, then fail without switching sources or checking out', () => {
  const fixture = configFetchFixture({ fail: true });
  assert.throws(fixture.fetch, /GitHub unavailable/);
  assert.equal(fixture.calls.filter(args => args.includes('fetch')).length, 1);
  assert.ok(!fixture.calls.some(args => args.includes('checkout')));
});

test('failed live reader-floor verification restores the previous writer', async () => {
  const configSha = 'a'.repeat(40);
  const digest = `sha256:${'c'.repeat(64)}`;
  const config = [
    `image: "<%= ENV['DOCKER_REGISTRY_USERNAME'] %>/mesh-lighthouse"`,
    'service: mesh-lighthouse',
    'proxy:',
    'env:',
    '  clear:',
    '    RUSTY_PUBLIC_ORIGIN: https://rusty.example',
    'accessories:',
    'volumes:',
    '  - mesh_lighthouse_blind_20261008:/data',
    '  clickhouse:',
  ].join('\n');
  assert.match(kamalImageConfig(config, 'ghcr.io/bobishh/rusty', undefined, true), /^    RUSTY_HOST_IROH_RELAY: "1"$/m);
  const artifact = {
    image: `ghcr.io/bobishh/rusty@${digest}`,
    binarySha256: 'd'.repeat(64),
    sourceSha: 'e'.repeat(40),
    sdkSha: 'f'.repeat(40),
    readers: { scopePolicy: 2, managementPolicy: 2, archiveStorage: 1, publicBoardPublication: 1 },
  };
  const spec = JSON.stringify({ kind: 'kamal', directory: '.release-config/hetzner_playground',
    configFile: 'config/deploy.mesh-lighthouse.yml', configSha, server: 'rusty.example', origin: 'https://rusty.example' });
  let aliasCreated = false;
  const calls = [];
  const run = (command, args, options = {}) => {
    calls.push([command, args, options]);
    if (command === 'ssh' && options.input?.includes('docker --config "$config_dir" pull')) {
      assert.equal(options.stdio[0], 'pipe', 'SSH must receive the preparation script on stdin');
    }
    if (command === 'git' && args[2] === 'rev-parse') return `${configSha}\n`;
    if (command === 'git' && args[2] === 'show') return config;
    if (command === 'docker' && args[0] === 'buildx' && args[1] === 'imagetools' && args[2] === 'inspect') {
      if (args[3].includes(':release-') && !aliasCreated) throw Object.assign(new Error('missing'), { stderr: 'manifest unknown' });
      return `Digest: ${digest}\n`;
    }
    if (command === 'docker' && args[2] === 'create') { aliasCreated = true; return ''; }
    if (command === 'ssh' && options.input?.includes("handoff(action")) return '{"version":"release-previous"}\n';
    if (command === 'ssh' && (options.input?.includes('docker inspect') || options.input?.includes('docker image inspect'))) {
      return JSON.stringify({ image: artifact.image, containerImageId: `sha256:${'b'.repeat(64)}`, repoDigests: [`ghcr.io/bobishh/rusty@${digest}`] });
    }
    return '';
  };
  const oldWorkspace = process.env.GITHUB_WORKSPACE;
  const oldToken = process.env.GH_TOKEN;
  process.env.GITHUB_WORKSPACE = '/tmp/rusty-release-test';
  process.env.GH_TOKEN = 'test-token';
  try {
    await assert.rejects(deployRustyArtifact(artifact, 'a'.repeat(64), spec, {
      run,
      readConfig: () => config,
      writeConfig: () => {},
      unlinkConfig: () => {},
      fetch: async () => Response.json({ status: 'ok', buildSha: artifact.sourceSha,
        artifactSha256: artifact.binarySha256, readers: { scopePolicy: 1, managementPolicy: 2, archiveStorage: 1, publicBoardPublication: 1 } }),
      verifyRestored: async () => {},
    }), /reader floor missing/);
    assert.ok(calls.some(([command, args]) => command === 'kamal' && args[0] === 'app' && args[1] === 'start' && args.includes('release-previous')));
    const stopped = calls.findIndex(([command, args]) => command === 'ssh' && args.at(-1).includes("'stop'"));
    const pulled = calls.findIndex(([command, args, options]) => command === 'ssh' && options.input?.includes('docker --config "$config_dir" pull'));
    const prepared = calls.findIndex(([command, args, options]) => command === 'ssh' && options.input?.includes('docker image inspect'));
    const rendered = calls.findIndex(([command, args]) => command === 'kamal' && args[0] === 'config');
    assert.ok(pulled >= 0 && prepared > pulled && stopped > prepared, 'the exact image must be pulled and verified before stopping the previous writer');
    assert.ok(rendered >= 0 && stopped > rendered, 'Kamal must render the deployment config before stopping the previous writer');
    assert.deepEqual(calls[rendered][2].stdio, ['ignore', 'ignore', 'ignore'], 'rendered config and secret values must stay out of logs');
    assert.ok(calls.some(([command, args]) => command === 'kamal' && args[0] === 'app' && args[1] === 'boot'));
    assert.ok(!calls.some(([command, args]) => command === 'kamal' && args[0] === 'deploy'), 'activation must not delete and pull the prepared image again after stopping storage');
    calls.length = 0;
    await deployRustyArtifact(artifact, 'a'.repeat(64), spec, {
      run,
      hostIrohRelay: false,
      readConfig: () => config,
      writeConfig: (_path, value) => assert.doesNotMatch(value, /RUSTY_HOST_IROH_RELAY/),
      unlinkConfig: () => {},
      fetch: async (url, init) => {
        if (url.endsWith('/health')) return Response.json({ status: 'ok', buildSha: artifact.sourceSha,
          artifactSha256: artifact.binarySha256, readers: artifact.readers });
        assert.ok(url.endsWith('/.well-known/mesh-lighthouse') || init?.method === 'OPTIONS');
        return new Response(null, { headers: { 'access-control-allow-origin': init.headers.Origin,
          'access-control-allow-methods': 'GET,PUT', 'access-control-allow-headers': 'authorization,content-type,x-rusty-identity-proof' } });
      },
    });
    assert.ok(!calls.some(([command, args]) => command === 'kamal' && args[0] === 'app' && args[1] === 'start'));
    calls.length = 0;
    await assert.rejects(deployRustyArtifact(artifact, 'a'.repeat(64), spec, {
      run: (command, args, options) => {
        if (command === 'ssh' && options?.input?.includes('docker --config "$config_dir" pull')) throw new Error('registry unavailable');
        return run(command, args, options);
      }, readConfig: () => config, writeConfig: () => {}, unlinkConfig: () => {},
    }), /registry unavailable/);
    assert.ok(!calls.some(([command, args]) => command === 'ssh' && args.at(-1).includes("'stop'")), 'failed image preparation must leave the running writer untouched');
    calls.length = 0;
    await assert.rejects(deployRustyArtifact(artifact, 'a'.repeat(64), spec, {
      run: (command, args, options) => {
        if (command === 'ssh' && options?.input?.includes('docker image inspect')) {
          return JSON.stringify({ image: artifact.image, containerImageId: `sha256:${'b'.repeat(64)}`, repoDigests: [`ghcr.io/bobishh/rusty@sha256:${'0'.repeat(64)}`] });
        }
        return run(command, args, options);
      }, readConfig: () => config, writeConfig: () => {}, unlinkConfig: () => {},
    }), /sealed Rusty image digest/);
    assert.ok(!calls.some(([command, args]) => command === 'ssh' && args.at(-1).includes("'stop'")), 'wrong prepared image must leave the running writer untouched');
    calls.length = 0;
    await assert.rejects(deployRustyArtifact(artifact, 'a'.repeat(64), spec, {
      run: (command, args, options = {}) => {
        if (command === 'kamal' && args[0] === 'config') {
          calls.push([command, args, options]);
          throw Object.assign(new Error('private config detail'), { status: 2 });
        }
        return run(command, args, options);
      }, readConfig: () => config, writeConfig: () => {}, unlinkConfig: () => {},
    }), /Kamal config render failed before Rusty storage handoff \(exit 2\)/);
    assert.ok(!calls.some(([command, args]) => command === 'ssh' && args.at(-1).includes("'stop'")), 'invalid Kamal config must leave the running writer untouched');
  } finally {
    if (oldWorkspace === undefined) delete process.env.GITHUB_WORKSPACE;
    else process.env.GITHUB_WORKSPACE = oldWorkspace;
    if (oldToken === undefined) delete process.env.GH_TOKEN;
    else process.env.GH_TOKEN = oldToken;
  }
});
