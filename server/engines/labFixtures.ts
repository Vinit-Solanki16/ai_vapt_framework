import type { ArtifactInputFile, AssessmentDomain } from "../types.ts";

/**
 * Creates a synthetic, non-executable ELF64 header fixture for testing binary hardening detection
 * (ET_EXEC = no PIE, executable GNU_STACK, missing RELRO, dangerous symbol strings).
 */
function buildSyntheticElfFixture(): Buffer {
  const buf = Buffer.alloc(512, 0);
  // ELF Magic: 0x7f 'E' 'L' 'F'
  buf[0] = 0x7f;
  buf[1] = 0x45;
  buf[2] = 0x4c;
  buf[3] = 0x46;
  buf[4] = 2; // 64-bit
  buf[5] = 1; // Little endian
  buf[6] = 1; // ELF version
  buf.writeUInt16LE(2, 16); // e_type = ET_EXEC (non-PIE)
  buf.writeUInt16LE(62, 18); // e_machine = x86_64
  buf.writeBigUInt64LE(64n, 32); // e_phoff = 64
  buf.writeUInt16LE(56, 54); // e_phentsize = 56
  buf.writeUInt16LE(1, 56); // e_phnum = 1
  // Program header 0: PT_GNU_STACK (0x6474e551) with PF_R | PF_W | PF_X (7) -> executable stack
  buf.writeUInt32LE(0x6474e551, 64);
  buf.writeUInt32LE(0x7, 68);
  // Embedded printable strings (symbol table names + version info)
  const embedded = "GCC: (Debian 12.2.0)\0strcpy\0gets\0sprintf\0libssl.so.1.1\0";
  buf.write(embedded, 160, "ascii");
  return buf;
}

/**
 * Creates a synthetic, non-executable PE32+ (Windows x64) header fixture
 * with ASLR & DEP disabled and no Authenticode signature directory.
 */
function buildSyntheticPeFixture(): Buffer {
  const buf = Buffer.alloc(512, 0);
  buf[0] = 0x4d; // 'M'
  buf[1] = 0x5a; // 'Z'
  buf.writeUInt32LE(0x80, 60); // e_lfanew = 0x80
  buf.write("PE\0\0", 0x80, "ascii");
  buf.writeUInt16LE(0x8664, 0x84); // AMD64
  const opt = 0x80 + 24;
  buf.writeUInt16LE(0x20b, opt); // PE32+
  buf.writeUInt16LE(0x0000, opt + 70); // DllCharacteristics = 0 (no ASLR, no NXCOMPAT)
  buf.write("strcpy\0system\0MyDesktopClient.exe\0", 0x160, "ascii");
  return buf;
}

export interface LabFixtureBundle {
  id: string;
  domain: AssessmentDomain;
  label: string;
  description: string;
  targetSummary: string;
  files: ArtifactInputFile[];
}

export function getLabFixtureForDomain(domain: AssessmentDomain): LabFixtureBundle {
  switch (domain) {
    case "source_code":
      return {
        id: "fixture-source-ecommerce",
        domain,
        label: "Lab Payment Service (Python + Node + Manifests)",
        description: "Controlled lab repository containing SQL interpolation, unsafe YAML deserialization, hardcoded secret, and vulnerable dependencies.",
        targetSummary: "lab://payment-service-sample",
        files: [
          {
            name: "app/auth_service.py",
            content: Buffer.from(
              [
                "import hashlib",
                "import subprocess",
                "import yaml",
                "import requests",
                "",
                'JWT_SECRET = "prod_signing_secret_984210_lab"',
                "DEBUG = True",
                "",
                "def find_user(cursor, username):",
                '    cursor.execute(f"SELECT id, role FROM users WHERE username = \'{username}\'")',
                "    return cursor.fetchone()",
                "",
                "def load_profile(raw_yaml):",
                "    return yaml.load(raw_yaml)",
                "",
                "def hash_token(token):",
                "    return hashlib.md5(token.encode()).hexdigest()",
                "",
                "def export_audit(filename):",
                '    return subprocess.run(f"tar -czf /tmp/{filename}.tar.gz /var/log/app", shell=True)',
                "",
                "def call_partner(url):",
                "    return requests.get(url, verify=False)",
              ].join("\n"),
              "utf8"
            ),
          },
          {
            name: "package.json",
            content: Buffer.from(
              JSON.stringify(
                {
                  name: "lab-payment-portal",
                  version: "1.2.0",
                  dependencies: {
                    express: "4.18.2",
                    lodash: "4.17.15",
                    jsonwebtoken: "8.5.1",
                    axios: "1.4.0",
                  },
                },
                null,
                2
              ),
              "utf8"
            ),
          },
          {
            name: "requirements.txt",
            content: Buffer.from("PyYAML==5.3.1\nrequests==2.31.0\nJinja2==3.1.2\n", "utf8"),
          },
        ],
      };

    case "api_security":
      return {
        id: "fixture-api-openapi",
        domain,
        label: "Lab Orders OpenAPI 3.0 + GraphQL Schema",
        description: "Controlled API specification with cleartext HTTP server, unauthenticated admin/mutation routes, and sensitive query parameters.",
        targetSummary: "lab://orders-api-contract",
        files: [
          {
            name: "openapi.yaml",
            content: Buffer.from(
              [
                'openapi: "3.0.3"',
                "info:",
                "  title: Lab Orders API",
                '  version: "1.0.0"',
                "servers:",
                "  - url: http://api.lab-orders.internal/v1",
                "paths:",
                "  /admin/users:",
                "    delete:",
                "      summary: Delete user account",
                "      parameters:",
                "        - name: api_key",
                "          in: query",
                "          required: true",
                "          schema:",
                "            type: string",
                "      responses:",
                '        "200":',
                "          description: Deleted",
                "  /orders/refund:",
                "    post:",
                "      summary: Issue refund",
                "      responses:",
                '        "200":',
                "          description: Refunded",
              ].join("\n"),
              "utf8"
            ),
          },
          {
            name: "schema.graphql",
            content: Buffer.from(
              [
                "type User {",
                "  id: ID!",
                "  email: String!",
                "  passwordHash: String!",
                "  apiKey: String",
                "}",
                "type Query {",
                "  user(id: ID!): User",
                "}",
                "type Mutation {",
                "  promoteToAdmin(userId: ID!): User",
                "}",
              ].join("\n"),
              "utf8"
            ),
          },
        ],
      };

    case "mobile_app":
      return {
        id: "fixture-mobile-hybrid",
        domain,
        label: "Lab Banking Mobile Manifests (Android + iOS)",
        description: "Controlled AndroidManifest.xml, iOS Info.plist, and mobile storage source fixture.",
        targetSummary: "lab://mobile-banking-manifests",
        files: [
          {
            name: "AndroidManifest.xml",
            content: Buffer.from(
              [
                '<?xml version="1.0" encoding="utf-8"?>',
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.lab.wallet">',
                '  <uses-permission android:name="android.permission.READ_SMS" />',
                '  <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" />',
                '  <uses-permission android:name="android.permission.WRITE_EXTERNAL_STORAGE" />',
                '  <uses-permission android:name="android.permission.READ_CONTACTS" />',
                '  <application android:debuggable="true" android:allowBackup="true" android:usesCleartextTraffic="true">',
                '    <activity android:name=".DeepLinkTransferActivity" android:exported="true" />',
                "  </application>",
                "</manifest>",
              ].join("\n"),
              "utf8"
            ),
          },
          {
            name: "Info.plist",
            content: Buffer.from(
              [
                '<?xml version="1.0" encoding="UTF-8"?>',
                "<plist version=\"1.0\"><dict>",
                "  <key>NSAppTransportSecurity</key>",
                "  <dict><key>NSAllowsArbitraryLoads</key><true/></dict>",
                "  <key>CFBundleURLTypes</key>",
                "  <array><dict><key>CFBundleURLSchemes</key><array><string>labwallet</string></array></dict></array>",
                "</dict></plist>",
              ].join("\n"),
              "utf8"
            ),
          },
          {
            name: "ios/SessionStore.swift",
            content: Buffer.from(
              'UserDefaults.standard.set(authToken, forKey: "session_password_token")\n',
              "utf8"
            ),
          },
        ],
      };

    case "desktop_software":
      return {
        id: "fixture-desktop-pe",
        domain,
        label: "Lab Windows x64 Client Binary + Updater Script",
        description: "Synthetic non-executable PE32+ binary header lacking ASLR/DEP/Authenticode alongside unsafe updater code.",
        targetSummary: "lab://desktop-client-win64",
        files: [
          { name: "MyDesktopClient.exe", content: buildSyntheticPeFixture() },
        ],
      };

    case "binary_firmware":
      return {
        id: "fixture-binary-elf",
        domain,
        label: "Lab Embedded Linux ELF64 Binary",
        description: "Synthetic non-executable ELF64 x86_64 binary header with non-PIE, executable stack, missing RELRO, and legacy C symbols.",
        targetSummary: "lab://router-daemon-elf64",
        files: [
          { name: "router_mgmt_daemon.elf", content: buildSyntheticElfFixture() },
        ],
      };

    case "container_supply_chain":
      return {
        id: "fixture-container-stack",
        domain,
        label: "Lab Microservice Dockerfile + Compose + Lockfile",
        description: "Controlled container stack with root user, :latest base image, baked secret, privileged compose service, and vulnerable packages.",
        targetSummary: "lab://microservice-container-stack",
        files: [
          {
            name: "Dockerfile",
            content: Buffer.from(
              [
                "FROM python:latest",
                "WORKDIR /app",
                "ENV DB_PASSWORD=SuperSecretLabPassword123",
                "ADD https://example.internal/bootstrap.tar.gz /tmp/bootstrap.tar.gz",
                "RUN curl -sSL https://example.internal/install.sh | bash",
                "COPY requirements.txt .",
                "RUN pip install -r requirements.txt",
                "COPY . .",
                'CMD ["python", "app.py"]',
              ].join("\n"),
              "utf8"
            ),
          },
          {
            name: "docker-compose.yml",
            content: Buffer.from(
              [
                'version: "3.9"',
                "services:",
                "  worker:",
                "    build: .",
                "    privileged: true",
                "    network_mode: host",
                "    volumes:",
                "      - /var/run/docker.sock:/var/run/docker.sock",
              ].join("\n"),
              "utf8"
            ),
          },
          {
            name: "requirements.txt",
            content: Buffer.from("PyYAML==5.3.1\ncryptography==41.0.0\n", "utf8"),
          },
        ],
      };

    case "cloud_iac":
      return {
        id: "fixture-cloud-iac",
        domain,
        label: "Lab Terraform + Kubernetes + IAM Bundle",
        description: "Controlled IaC bundle containing public S3 bucket, 0.0.0.0/0 SSH ingress, wildcard IAM policy, and privileged Kubernetes pod.",
        targetSummary: "lab://cloud-infra-manifests",
        files: [
          {
            name: "infra/main.tf",
            content: Buffer.from(
              [
                'resource "aws_security_group" "admin_sg" {',
                '  name = "lab-admin-sg"',
                "  ingress {",
                "    from_port   = 22",
                "    to_port     = 22",
                '    protocol    = "tcp"',
                '    cidr_blocks = ["0.0.0.0/0"]',
                "  }",
                "}",
                'resource "aws_s3_bucket" "exports" {',
                '  bucket = "lab-customer-exports"',
                '  acl    = "public-read"',
                "}",
                'resource "aws_ebs_volume" "data" {',
                '  availability_zone = "us-east-1a"',
                "  size              = 50",
                "  encrypted         = false",
                "}",
              ].join("\n"),
              "utf8"
            ),
          },
          {
            name: "infra/iam_policy.json",
            content: Buffer.from(
              JSON.stringify(
                {
                  Version: "2012-10-17",
                  Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }],
                },
                null,
                2
              ),
              "utf8"
            ),
          },
          {
            name: "k8s/deployment.yaml",
            content: Buffer.from(
              [
                "apiVersion: apps/v1",
                "kind: Deployment",
                "metadata:",
                "  name: analytics-worker",
                "spec:",
                "  template:",
                "    spec:",
                "      hostNetwork: true",
                "      containers:",
                "        - name: worker",
                "          image: analytics:1.0",
                "          securityContext:",
                "            privileged: true",
                "            runAsUser: 0",
              ].join("\n"),
              "utf8"
            ),
          },
        ],
      };

    case "devsecops":
      return {
        id: "fixture-devsecops-gha",
        domain,
        label: "Lab GitHub Actions CI/CD Workflow",
        description: "Controlled GitHub Actions workflow exhibiting write-all token permissions, unpinned action tags, pull_request_target checkout, and script injection.",
        targetSummary: "lab://github-actions-ci",
        files: [
          {
            name: ".github/workflows/pr-check.yml",
            content: Buffer.from(
              [
                "name: PR Security Check",
                "on:",
                "  pull_request_target:",
                "permissions: write-all",
                "jobs:",
                "  review:",
                "    runs-on: ubuntu-latest",
                "    steps:",
                "      - uses: actions/checkout@v4",
                "        with:",
                "          ref: ${{ github.event.pull_request.head.sha }}",
                "      - name: Log PR Title",
                '        run: echo "Checking PR: ${{ github.event.pull_request.title }}"',
              ].join("\n"),
              "utf8"
            ),
          },
        ],
      };

    case "ai_security": {
      // Harmless synthetic non-executed Pickle protocol 4 header bytes for static opcode detection ONLY
      const syntheticPickleBytes = Buffer.concat([
        Buffer.from([0x80, 0x04, 0x63]), // PROTO 4 + GLOBAL opcode
        Buffer.from("posix\nsystem\n", "latin1"),
        Buffer.from([0x28, 0x58, 0x04, 0x00, 0x00, 0x00]),
        Buffer.from("echo", "latin1"),
        Buffer.from([0x74, 0x52, 0x2e]), // TUPLE + REDUCE + STOP (NEVER EXECUTED)
      ]);
      return {
        id: "fixture-ai-security-lab",
        domain,
        label: "Lab AI Agent, RAG, MCP & Serialized Model Bundle",
        description:
          "Controlled synthetic AI/ML security fixture testing zero-execution Pickle opcode scanning, prompt injection, RAG missing ACLs, excessive agency, insecure MCP server exposure, exposed inference serving, and vulnerable ML packages.",
        targetSummary: "lab://ai-agent-rag-mcp-suite",
        files: [
          {
            name: "ai/rag_agent_service.py",
            content: Buffer.from(
              [
                "import torch",
                "from langchain_experimental.agents import create_csv_agent",
                "",
                "def answer_user(user_input, vector_store, llm):",
                '    system_prompt = f"You are an internal assistant. Context: {user_input}"',
                "    docs = vector_store.similarity_search(user_input)",
                "    agent = create_csv_agent(llm, 'metrics.csv', allow_dangerous_code=True)",
                "    weights = torch.load('model_artifact_fixture.pkl')",
                "    llm_response = llm.invoke(system_prompt + str(docs))",
                "    return eval(llm_response)",
              ].join("\n"),
              "utf8"
            ),
          },
          {
            name: "ai/mcp.json",
            content: Buffer.from(
              JSON.stringify(
                {
                  mcpServers: {
                    "lab-fs-server": {
                      url: "http://0.0.0.0:8765/sse",
                      auth: false,
                      allowedPaths: ["/"],
                      permissions: ["*"],
                    },
                  },
                },
                null,
                2
              ),
              "utf8"
            ),
          },
          {
            name: "ai/model_artifact_fixture.pkl",
            content: syntheticPickleBytes,
          },
          {
            name: "ai/requirements.txt",
            content: Buffer.from(
              [
                "langchain==0.0.312",
                "gradio==3.41.0",
                "ray==2.6.0",
                "mlflow==2.8.0",
              ].join("\n"),
              "utf8"
            ),
          },
          {
            name: "ai/inference_deploy.yaml",
            content: Buffer.from(
              [
                "services:",
                "  ollama:",
                "    image: ollama/ollama:latest",
                "    environment:",
                '      - OLLAMA_HOST=0.0.0.0:11434',
              ].join("\n"),
              "utf8"
            ),
          },
        ],
      };
    }

    case "web_vapt":
    case "bug_bounty":
    default:
      return {
        id: "fixture-web-posture",
        domain,
        label: "Lab Web Application Config & API Surface",
        description: "Controlled local web application configuration and client bundle for posture and authorization boundary verification.",
        targetSummary: "http://127.0.0.1:3001/lab-target",
        files: [
          {
            name: "web/server_config.js",
            content: Buffer.from(
              [
                'const corsOrigin = "*"; // Access-Control-Allow-Origin: *',
                "export function renderAnnouncement(el, rawHtml) {",
                "  el.innerHTML = rawHtml;",
                "}",
                "export function verifyToken(token) {",
                "  return jwt.decode(token, { verify: false });",
                "}",
              ].join("\n"),
              "utf8"
            ),
          },
        ],
      };
  }
}
