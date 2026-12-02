package jsresolve

// These lockfiles are byte for byte what the real package managers wrote inside Docker (node:22-alpine) for the
// project whose manifests sit beside each one. They are Go strings so that no lockfile is committed to the tree.

type aliasRealProject struct {
	tool      string
	lockfile  string
	lock      string
	manifests map[string]string
}

var aliasRealProjects = map[string]aliasRealProject{
	"npm": {tool: "npm 10.9 (lockfileVersion 3)", lockfile: "package-lock.json", lock: `{
  "name": "mono",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "mono",
      "workspaces": [
        "packages/*"
      ],
      "dependencies": {
        "debug": "4.3.4",
        "ms": "2.0.0"
      },
      "devDependencies": {
        "@types/ms": "0.7.34"
      }
    },
    "node_modules/@repo/app": {
      "resolved": "packages/app",
      "link": true
    },
    "node_modules/@repo/lib": {
      "resolved": "packages/lib",
      "link": true
    },
    "node_modules/@types/ms": {
      "version": "0.7.34",
      "resolved": "https://registry.npmjs.org/@types/ms/-/ms-0.7.34.tgz",
      "integrity": "sha512-nG96G3Wp6acyAgJqGasjODb+acrI7KltPiRxzHPXnP3NgI28bpQDRv53olbqGXbfcgF5aiiHmO3xpwEpS5Ld9g==",
      "dev": true,
      "license": "MIT"
    },
    "node_modules/debug": {
      "version": "4.3.4",
      "resolved": "https://registry.npmjs.org/debug/-/debug-4.3.4.tgz",
      "integrity": "sha512-PRWFHuSU3eDtQJPvnNY7Jcket1j0t5OuOsFzPPzsekD52Zl8qUfFIPEiswXqIvHWGVHOgX+7G/vCNNhehwxfkQ==",
      "license": "MIT",
      "dependencies": {
        "ms": "2.1.2"
      },
      "engines": {
        "node": ">=6.0"
      },
      "peerDependenciesMeta": {
        "supports-color": {
          "optional": true
        }
      }
    },
    "node_modules/debug/node_modules/ms": {
      "version": "2.1.2",
      "resolved": "https://registry.npmjs.org/ms/-/ms-2.1.2.tgz",
      "integrity": "sha512-sGkPx+VjMtmA6MX27oA4FBFELFCZZ4S4XqeGOXCv68tT+jb3vk/RyaKWP0PTKyWtmLSM0b+adUTEvbs1PEaH2w==",
      "license": "MIT"
    },
    "node_modules/ms": {
      "version": "2.0.0",
      "resolved": "https://registry.npmjs.org/ms/-/ms-2.0.0.tgz",
      "integrity": "sha512-Tpp60P6IUJDTuOq/5Z8cdskzJujfwqfOTkrwIwj7IRISpnkJnT6SyJ4PCPnGMoFjC9ddhal5KVIYtAt97ix05A==",
      "license": "MIT"
    },
    "node_modules/msalias": {
      "name": "ms",
      "version": "2.1.3",
      "resolved": "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz",
      "integrity": "sha512-6FlzubTLZG3J2a/NVCAleEhjzq5oxgHyaCU9yYXvcLsvoVaHJq/s5xXI6/XXP6tz7R9xAOtHnSO/tXtF3WRTlA==",
      "license": "MIT"
    },
    "node_modules/tsms": {
      "name": "@types/ms",
      "version": "2.1.0",
      "resolved": "https://registry.npmjs.org/@types/ms/-/ms-2.1.0.tgz",
      "integrity": "sha512-GsCCIZDE/p3i96vtEqx+7dBUGXrc7zeSK3wwPHIaRThS+9OhWIXRqzs4d6k1SVU8g91DrNRWxWUGhp5KXQb2VA==",
      "license": "MIT"
    },
    "packages/app": {
      "name": "@repo/app",
      "version": "1.0.0",
      "dependencies": {
        "ms": "2.1.3"
      },
      "devDependencies": {
        "@types/ms": "2.1.0"
      }
    },
    "packages/app/node_modules/@types/ms": {
      "version": "2.1.0",
      "resolved": "https://registry.npmjs.org/@types/ms/-/ms-2.1.0.tgz",
      "integrity": "sha512-GsCCIZDE/p3i96vtEqx+7dBUGXrc7zeSK3wwPHIaRThS+9OhWIXRqzs4d6k1SVU8g91DrNRWxWUGhp5KXQb2VA==",
      "dev": true,
      "license": "MIT"
    },
    "packages/app/node_modules/ms": {
      "version": "2.1.3",
      "resolved": "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz",
      "integrity": "sha512-6FlzubTLZG3J2a/NVCAleEhjzq5oxgHyaCU9yYXvcLsvoVaHJq/s5xXI6/XXP6tz7R9xAOtHnSO/tXtF3WRTlA==",
      "license": "MIT"
    },
    "packages/lib": {
      "name": "@repo/lib",
      "version": "1.0.0",
      "dependencies": {
        "@repo/app": "*",
        "ms": "2.0.0",
        "msalias": "npm:ms@2.1.3",
        "tsms": "npm:@types/ms@2.1.0"
      }
    }
  }
}
`, manifests: map[string]string{
		"package.json": `{ "name": "mono", "private": true,  "workspaces": ["packages/*"],
  "dependencies": { "ms": "2.0.0", "debug": "4.3.4" }, "devDependencies": { "@types/ms": "0.7.34" } }
`,
		"packages/lib/package.json": `{ "name": "@repo/lib", "version": "1.0.0",
  "dependencies": { "ms": "2.0.0", "@repo/app": "*", "msalias": "npm:ms@2.1.3", "tsms": "npm:@types/ms@2.1.0" } }
`,
		"packages/app/package.json": `{ "name": "@repo/app", "version": "1.0.0",
  "dependencies": { "ms": "2.1.3" }, "devDependencies": { "@types/ms": "2.1.0" } }
`,
	}},
	"pnpm8": {tool: "pnpm 8.15.9 (lockfileVersion 6.0)", lockfile: "pnpm-lock.yaml", lock: `lockfileVersion: '6.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

importers:

  .:
    dependencies:
      debug:
        specifier: 4.3.4
        version: 4.3.4
      ms:
        specifier: 2.0.0
        version: 2.0.0
    devDependencies:
      '@types/ms':
        specifier: 0.7.34
        version: 0.7.34

  packages/app:
    dependencies:
      ms:
        specifier: 2.1.3
        version: 2.1.3
    devDependencies:
      '@types/ms':
        specifier: 2.1.0
        version: 2.1.0

  packages/lib:
    dependencies:
      '@repo/app':
        specifier: workspace:*
        version: link:../app
      ms:
        specifier: 2.0.0
        version: 2.0.0
      msalias:
        specifier: npm:ms@2.1.3
        version: /ms@2.1.3

packages:

  /@types/ms@0.7.34:
    resolution: {integrity: sha512-nG96G3Wp6acyAgJqGasjODb+acrI7KltPiRxzHPXnP3NgI28bpQDRv53olbqGXbfcgF5aiiHmO3xpwEpS5Ld9g==}
    dev: true

  /@types/ms@2.1.0:
    resolution: {integrity: sha512-GsCCIZDE/p3i96vtEqx+7dBUGXrc7zeSK3wwPHIaRThS+9OhWIXRqzs4d6k1SVU8g91DrNRWxWUGhp5KXQb2VA==}
    dev: true

  /debug@4.3.4:
    resolution: {integrity: sha512-PRWFHuSU3eDtQJPvnNY7Jcket1j0t5OuOsFzPPzsekD52Zl8qUfFIPEiswXqIvHWGVHOgX+7G/vCNNhehwxfkQ==}
    engines: {node: '>=6.0'}
    peerDependencies:
      supports-color: '*'
    peerDependenciesMeta:
      supports-color:
        optional: true
    dependencies:
      ms: 2.1.2
    dev: false

  /ms@2.0.0:
    resolution: {integrity: sha512-Tpp60P6IUJDTuOq/5Z8cdskzJujfwqfOTkrwIwj7IRISpnkJnT6SyJ4PCPnGMoFjC9ddhal5KVIYtAt97ix05A==}
    dev: false

  /ms@2.1.2:
    resolution: {integrity: sha512-sGkPx+VjMtmA6MX27oA4FBFELFCZZ4S4XqeGOXCv68tT+jb3vk/RyaKWP0PTKyWtmLSM0b+adUTEvbs1PEaH2w==}
    dev: false

  /ms@2.1.3:
    resolution: {integrity: sha512-6FlzubTLZG3J2a/NVCAleEhjzq5oxgHyaCU9yYXvcLsvoVaHJq/s5xXI6/XXP6tz7R9xAOtHnSO/tXtF3WRTlA==}
    dev: false
`, manifests: map[string]string{
		"package.json": `{ "name": "mono", "private": true,  "workspaces": ["packages/*"],
  "dependencies": { "ms": "2.0.0", "debug": "4.3.4" }, "devDependencies": { "@types/ms": "0.7.34" } }
`,
		"packages/lib/package.json": `{ "name": "@repo/lib", "version": "1.0.0",
  "dependencies": { "ms": "2.0.0", "@repo/app": "workspace:*", "msalias": "npm:ms@2.1.3" } }
`,
		"packages/app/package.json": `{ "name": "@repo/app", "version": "1.0.0",
  "dependencies": { "ms": "2.1.3" }, "devDependencies": { "@types/ms": "2.1.0" } }
`,
		"pnpm-workspace.yaml": `packages:
  - "packages/*"
`,
	}},
	"pnpm9": {tool: "pnpm 9.15.9 (lockfileVersion 9.0)", lockfile: "pnpm-lock.yaml", lock: `lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

importers:

  .:
    dependencies:
      debug:
        specifier: 4.3.4
        version: 4.3.4
      ms:
        specifier: 2.0.0
        version: 2.0.0
    devDependencies:
      '@types/ms':
        specifier: 0.7.34
        version: 0.7.34

  packages/app:
    dependencies:
      ms:
        specifier: 2.1.3
        version: 2.1.3
    devDependencies:
      '@types/ms':
        specifier: 2.1.0
        version: 2.1.0

  packages/lib:
    dependencies:
      '@repo/app':
        specifier: workspace:*
        version: link:../app
      ms:
        specifier: 2.0.0
        version: 2.0.0
      msalias:
        specifier: npm:ms@2.1.3
        version: ms@2.1.3

packages:

  '@types/ms@0.7.34':
    resolution: {integrity: sha512-nG96G3Wp6acyAgJqGasjODb+acrI7KltPiRxzHPXnP3NgI28bpQDRv53olbqGXbfcgF5aiiHmO3xpwEpS5Ld9g==}

  '@types/ms@2.1.0':
    resolution: {integrity: sha512-GsCCIZDE/p3i96vtEqx+7dBUGXrc7zeSK3wwPHIaRThS+9OhWIXRqzs4d6k1SVU8g91DrNRWxWUGhp5KXQb2VA==}

  debug@4.3.4:
    resolution: {integrity: sha512-PRWFHuSU3eDtQJPvnNY7Jcket1j0t5OuOsFzPPzsekD52Zl8qUfFIPEiswXqIvHWGVHOgX+7G/vCNNhehwxfkQ==}
    engines: {node: '>=6.0'}
    peerDependencies:
      supports-color: '*'
    peerDependenciesMeta:
      supports-color:
        optional: true

  ms@2.0.0:
    resolution: {integrity: sha512-Tpp60P6IUJDTuOq/5Z8cdskzJujfwqfOTkrwIwj7IRISpnkJnT6SyJ4PCPnGMoFjC9ddhal5KVIYtAt97ix05A==}

  ms@2.1.2:
    resolution: {integrity: sha512-sGkPx+VjMtmA6MX27oA4FBFELFCZZ4S4XqeGOXCv68tT+jb3vk/RyaKWP0PTKyWtmLSM0b+adUTEvbs1PEaH2w==}

  ms@2.1.3:
    resolution: {integrity: sha512-6FlzubTLZG3J2a/NVCAleEhjzq5oxgHyaCU9yYXvcLsvoVaHJq/s5xXI6/XXP6tz7R9xAOtHnSO/tXtF3WRTlA==}

snapshots:

  '@types/ms@0.7.34': {}

  '@types/ms@2.1.0': {}

  debug@4.3.4:
    dependencies:
      ms: 2.1.2

  ms@2.0.0: {}

  ms@2.1.2: {}

  ms@2.1.3: {}
`, manifests: map[string]string{
		"package.json": `{ "name": "mono", "private": true,  "workspaces": ["packages/*"],
  "dependencies": { "ms": "2.0.0", "debug": "4.3.4" }, "devDependencies": { "@types/ms": "0.7.34" } }
`,
		"packages/lib/package.json": `{ "name": "@repo/lib", "version": "1.0.0",
  "dependencies": { "ms": "2.0.0", "@repo/app": "workspace:*", "msalias": "npm:ms@2.1.3" } }
`,
		"packages/app/package.json": `{ "name": "@repo/app", "version": "1.0.0",
  "dependencies": { "ms": "2.1.3" }, "devDependencies": { "@types/ms": "2.1.0" } }
`,
		"pnpm-workspace.yaml": `packages:
  - "packages/*"
`,
	}},
	"yarn": {tool: "Yarn Berry 4.5.0", lockfile: "yarn.lock", lock: `# This file is generated by running "yarn install" inside your project.
# Manual changes might be lost - proceed with caution!

__metadata:
  version: 8
  cacheKey: 10c0

"@repo/app@workspace:*, @repo/app@workspace:packages/app":
  version: 0.0.0-use.local
  resolution: "@repo/app@workspace:packages/app"
  dependencies:
    "@types/ms": "npm:2.1.0"
    ms: "npm:2.1.3"
  languageName: unknown
  linkType: soft

"@repo/lib@workspace:packages/lib":
  version: 0.0.0-use.local
  resolution: "@repo/lib@workspace:packages/lib"
  dependencies:
    "@repo/app": "workspace:*"
    ms: "npm:2.0.0"
    msalias: "npm:ms@2.1.3"
  languageName: unknown
  linkType: soft

"@types/ms@npm:0.7.34":
  version: 0.7.34
  resolution: "@types/ms@npm:0.7.34"
  checksum: 10c0/ac80bd90012116ceb2d188fde62d96830ca847823e8ca71255616bc73991aa7d9f057b8bfab79e8ee44ffefb031ddd1bcce63ea82f9e66f7c31ec02d2d823ccc
  languageName: node
  linkType: hard

"@types/ms@npm:2.1.0":
  version: 2.1.0
  resolution: "@types/ms@npm:2.1.0"
  checksum: 10c0/5ce692ffe1549e1b827d99ef8ff71187457e0eb44adbae38fdf7b9a74bae8d20642ee963c14516db1d35fa2652e65f47680fdf679dcbde52bbfadd021f497225
  languageName: node
  linkType: hard

"debug@npm:4.3.4":
  version: 4.3.4
  resolution: "debug@npm:4.3.4"
  dependencies:
    ms: "npm:2.1.2"
  peerDependenciesMeta:
    supports-color:
      optional: true
  checksum: 10c0/cedbec45298dd5c501d01b92b119cd3faebe5438c3917ff11ae1bff86a6c722930ac9c8659792824013168ba6db7c4668225d845c633fbdafbbf902a6389f736
  languageName: node
  linkType: hard

"mono@workspace:.":
  version: 0.0.0-use.local
  resolution: "mono@workspace:."
  dependencies:
    "@types/ms": "npm:0.7.34"
    debug: "npm:4.3.4"
    ms: "npm:2.0.0"
  languageName: unknown
  linkType: soft

"ms@npm:2.0.0":
  version: 2.0.0
  resolution: "ms@npm:2.0.0"
  checksum: 10c0/f8fda810b39fd7255bbdc451c46286e549794fcc700dc9cd1d25658bbc4dc2563a5de6fe7c60f798a16a60c6ceb53f033cb353f493f0cf63e5199b702943159d
  languageName: node
  linkType: hard

"ms@npm:2.1.2":
  version: 2.1.2
  resolution: "ms@npm:2.1.2"
  checksum: 10c0/a437714e2f90dbf881b5191d35a6db792efbca5badf112f87b9e1c712aace4b4b9b742dd6537f3edf90fd6f684de897cec230abde57e87883766712ddda297cc
  languageName: node
  linkType: hard

"ms@npm:2.1.3, msalias@npm:ms@2.1.3":
  version: 2.1.3
  resolution: "ms@npm:2.1.3"
  checksum: 10c0/d924b57e7312b3b63ad21fc5b3dc0af5e78d61a1fc7cfb5457edaf26326bf62be5307cc87ffb6862ef1c2b33b0233cdb5d4f01c4c958cc0d660948b65a287a48
  languageName: node
  linkType: hard
`, manifests: map[string]string{
		"package.json": `{
  "name": "mono",
  "private": true,
  "packageManager": "yarn@4.5.0",
  "workspaces": [
    "packages/*"
  ],
  "dependencies": {
    "debug": "4.3.4",
    "ms": "2.0.0"
  },
  "devDependencies": {
    "@types/ms": "0.7.34"
  }
}
`,
		"packages/lib/package.json": `{
  "name": "@repo/lib",
  "version": "1.0.0",
  "dependencies": {
    "@repo/app": "workspace:*",
    "ms": "2.0.0",
    "msalias": "npm:ms@2.1.3"
  }
}
`,
		"packages/app/package.json": `{
  "name": "@repo/app",
  "version": "1.0.0",
  "dependencies": {
    "ms": "2.1.3"
  },
  "devDependencies": {
    "@types/ms": "2.1.0"
  }
}
`,
		".yarnrc.yml": `nodeLinker: node-modules
enableTelemetry: false
`,
	}},
}
