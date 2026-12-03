/**
 * Forgeproof Multi-Agent Communication & Activity Engine
 * Pure, dependency-free state machine modeling trust-separated agents,
 * inter-agent conversations, active tasks, and authority boundaries.
 */

export const AGENTS = [
  {
    id: "owner",
    name: "Owner",
    shortName: "Owner",
    role: "Human Authority & Sign-off",
    zone: "control",
    authority: "Ed25519 Root Key",
    x: 175,
    y: 64,
  },
  {
    id: "controller",
    name: "Controller",
    shortName: "Controller",
    role: "Task State, Epochs & Leases",
    zone: "control",
    authority: "Authority Journal",
    x: 520,
    y: 64,
  },
  {
    id: "planner",
    name: "Planner",
    shortName: "Planner",
    role: "Scope Contract & Context",
    zone: "control",
    authority: "Read-Only Context",
    x: 865,
    y: 64,
  },
  {
    id: "solver",
    name: "Solver",
    shortName: "Solver",
    role: "Untrusted Candidate Author",
    zone: "execution",
    authority: "Zero Approval Power",
    x: 345,
    y: 168,
  },
  {
    id: "gateway",
    name: "Model Gateway",
    shortName: "Model Gateway",
    role: "Credentialed Provider Broker",
    zone: "execution",
    authority: "Broker Token Vault",
    x: 695,
    y: 168,
  },
  {
    id: "builder",
    name: "Builder",
    shortName: "Builder",
    role: "Credential-Free Isolated Build",
    zone: "verification",
    authority: "Ephemeral Sandbox",
    x: 175,
    y: 272,
  },
  {
    id: "verifier",
    name: "Verifier",
    shortName: "Verifier",
    role: "Independent Evidence Gate",
    zone: "verification",
    authority: "Verifier Ed25519 Key",
    x: 520,
    y: 272,
  },
  {
    id: "mailbox",
    name: "Mailbox",
    shortName: "Mailbox",
    role: "Signed Packet Delivery",
    zone: "verification",
    authority: "Independent Witness",
    x: 865,
    y: 272,
  },
];

export const AGENT_MAP = Object.fromEntries(AGENTS.map((a) => [a.id, a]));

export const TRUST_ZONES = [
  { id: "control", label: "Control & Authority Plane", y: 12, height: 92 },
  { id: "execution", label: "Untrusted Candidate Plane", y: 116, height: 92 },
  { id: "verification", label: "Independent Build, Verify & Delivery", y: 220, height: 92 },
];

export function createScenarioCatalog() {
  return [
    {
      id: "verified-delivery",
      title: "Verified Feature Delivery",
      taskId: "TSK-4108",
      summary: "End-to-end verified patch to harden replay cursor bounds across all 8 trust-separated agents.",
      messages: [
        {
          id: "m-101",
          seq: 1,
          timestamp: "10:02:01",
          from: "owner",
          to: "controller",
          category: "directive",
          channel: "task.submit",
          outcome: "accepted",
          epoch: 1,
          digest: "sha256:8f2e41b9",
          operationKey: "op:submit:4108:v1",
          boundary: "Human → Authority Journal",
          utterance: "Submit task TSK-4108: enforce strict upper bounds on replay cursors and reject out-of-scope tenant reads.",
          why: "Owner signs the task intent with a unique operation key so retries cannot create duplicate tasks.",
          senderActivity: "Submitted signed task contract TSK-4108; awaiting verified delivery packet.",
          receiverActivity: "Persisted intent in authority journal and opened finite Epoch 1.",
          payload: {
            task_id: "TSK-4108",
            intent: "enforce_replay_cursor_bounds",
            signer: "owner-ed25519-01",
            canonical_digest: "sha256:8f2e41b90c33",
          },
        },
        {
          id: "m-102",
          seq: 2,
          timestamp: "10:02:04",
          from: "controller",
          to: "planner",
          category: "handoff",
          channel: "scope.request",
          outcome: "accepted",
          epoch: 1,
          digest: "sha256:3a9d12e4",
          operationKey: "op:scope:4108:e1",
          boundary: "Authority → Read-Only Context",
          utterance: "Scope TSK-4108 under Epoch 1. Identify affected storage modules and bind exact base tree digest.",
          why: "Controller delegates read-only retrieval to Planner before granting any candidate execution lease.",
          senderActivity: "Waiting for scoped file manifest and pinned base digest from Planner.",
          receiverActivity: "Scanning storage projection modules and computing pinned base snapshot digest.",
          payload: {
            epoch_id: 1,
            allowed_paths: ["forgeproof/transport/", "forgeproof/storage/"],
            acl_classification: "internal-eng",
          },
        },
        {
          id: "m-103",
          seq: 3,
          timestamp: "10:02:08",
          from: "planner",
          to: "solver",
          category: "handoff",
          channel: "contract.brief",
          outcome: "accepted",
          epoch: 1,
          digest: "sha256:6c01fb8a",
          operationKey: "op:brief:4108:e1",
          boundary: "Control Plane → Untrusted Candidate",
          utterance: "Here is your scoped contract for TSK-4108: touch only cursor validation in transport/replay.py. No credentials or verifier access granted.",
          why: "Solver receives only the minimum context required and zero verifier secrets or approval authority.",
          senderActivity: "Published scoped brief with pinned base commit sha256:6c01fb8a.",
          receiverActivity: "Analyzing replay cursor edge cases and preparing prompt for Model Gateway.",
          payload: {
            base_tree_digest: "sha256:6c01fb8a941d",
            target_files: ["forgeproof/transport/replay.py"],
            constraints: ["fail_closed_on_acl_miss", "no_unbounded_cursor"],
          },
        },
        {
          id: "m-104",
          seq: 4,
          timestamp: "10:02:13",
          from: "solver",
          to: "gateway",
          category: "handoff",
          channel: "model.infer",
          outcome: "accepted",
          epoch: 1,
          digest: "sha256:7d42aa0e",
          operationKey: "op:infer:4108:r1",
          boundary: "Untrusted Candidate → Broker Vault",
          utterance: "Synthesize candidate patch diff for replay cursor bounds using qualified route claude-sonnet-pinned.",
          why: "Solver never holds provider API keys; Model Gateway enforces pinned model IDs, byte limits, and broker-only credentials.",
          senderActivity: "Waiting on bounded inference response from Model Gateway.",
          receiverActivity: "Checking route qualification, attaching broker credential, and streaming bounded completion.",
          payload: {
            route: "anthropic-messages-pinned",
            max_response_bytes: 262144,
            lease_binding: { task_id: "TSK-4108", epoch_id: 1 },
          },
        },
        {
          id: "m-105",
          seq: 5,
          timestamp: "10:02:19",
          from: "gateway",
          to: "solver",
          category: "handoff",
          channel: "model.settled",
          outcome: "accepted",
          epoch: 1,
          digest: "sha256:1b84e902",
          operationKey: "op:infer:4108:r1:ack",
          boundary: "Broker Vault → Untrusted Candidate",
          utterance: "Settled completion cleanly (1,840 tokens, zero alias drift). Returning candidate unified diff.",
          why: "Gateway records durable settlement so retries never bill or dispatch twice.",
          senderActivity: "Settled provider call and cleared ephemeral request buffer.",
          receiverActivity: "Packaging candidate patch p-4108-a for submission to Controller.",
          payload: {
            settlement: "SETTLED",
            provider_model_verified: true,
            diff_bytes: 1420,
          },
        },
        {
          id: "m-106",
          seq: 6,
          timestamp: "10:02:23",
          from: "solver",
          to: "controller",
          category: "handoff",
          channel: "candidate.propose",
          outcome: "accepted",
          epoch: 1,
          digest: "sha256:9e51d7c3",
          operationKey: "op:propose:4108:p1",
          boundary: "Untrusted Candidate → Authority Journal",
          utterance: "Submitting candidate patch p-4108-a (+34/-11 lines in transport/replay.py). Requesting isolated build.",
          why: "Solver cannot invoke Builder or Verifier directly and cannot mark its own patch passing.",
          senderActivity: "Candidate patch p-4108-a submitted; waiting for independent verification result.",
          receiverActivity: "Validated patch scope and dispatching credential-free build job.",
          payload: {
            candidate_id: "p-4108-a",
            patch_digest: "sha256:9e51d7c3a801",
            self_approval_allowed: false,
          },
        },
        {
          id: "m-107",
          seq: 7,
          timestamp: "10:02:27",
          from: "controller",
          to: "builder",
          category: "handoff",
          channel: "build.dispatch",
          outcome: "accepted",
          epoch: 1,
          digest: "sha256:9e51d7c3",
          operationKey: "op:build:4108:b1",
          boundary: "Authority → Ephemeral Sandbox",
          utterance: "Build candidate patch p-4108-a against pinned base sha256:6c01fb8a in a credential-free sandbox.",
          why: "Intent is recorded before dispatch; Builder runs with zero network secrets and path-traversal guards.",
          senderActivity: "Tracking active build lease b1 under Epoch 1.",
          receiverActivity: "Applying patch cleanly, checking case-collisions, and producing immutable subject digest.",
          payload: {
            sandbox_profile: "credential-free-linux-py312",
            base_digest: "sha256:6c01fb8a",
            patch_digest: "sha256:9e51d7c3",
          },
        },
        {
          id: "m-108",
          seq: 8,
          timestamp: "10:02:34",
          from: "builder",
          to: "verifier",
          category: "verification",
          channel: "subject.handoff",
          outcome: "verified",
          epoch: 1,
          digest: "sha256:4f09c2b1",
          operationKey: "op:subject:4108:s1",
          boundary: "Sandbox → Independent Verifier",
          utterance: "Immutable build artifact sha256:4f09c2b1 is ready. Environment manifest and file tree hashes attached.",
          why: "Verifier binds every check result to the exact subject and environment digest emitted by Builder.",
          senderActivity: "Tearing down ephemeral sandbox after emitting signed build subject digest.",
          receiverActivity: "Running sensitivity baseline control first, then executing replay security checks.",
          payload: {
            subject_digest: "sha256:4f09c2b100ef",
            env_digest: "sha256:env-py312-c91",
            path_traversal_check: "PASS",
          },
        },
        {
          id: "m-109",
          seq: 9,
          timestamp: "10:02:41",
          from: "verifier",
          to: "controller",
          category: "verification",
          channel: "receipt.signed",
          outcome: "verified",
          epoch: 1,
          digest: "sha256:c17b84fa",
          operationKey: "op:receipt:4108:v1",
          boundary: "Independent Verifier → Authority Journal",
          utterance: "Signed Ed25519 verification receipt: baseline sensitivity confirmed (known bug failed), candidate passed 18/18 checks, zero contradictions.",
          why: "Only the independent Verifier holds the verifier signing key; Solver cannot forge or alter receipts.",
          senderActivity: "Archived signed receipt sha256:c17b84fa and returned to standby.",
          receiverActivity: "Verified Ed25519 signature, checked freshness, and preparing Mailbox commit.",
          payload: {
            verdict: "VERIFIED",
            sensitivity_control: "BASELINE_FAILED_AS_EXPECTED",
            checks_passed: 18,
            signature_alg: "RFC8032-Ed25519",
          },
        },
        {
          id: "m-110",
          seq: 10,
          timestamp: "10:02:45",
          from: "controller",
          to: "mailbox",
          category: "verification",
          channel: "packet.commit",
          outcome: "verified",
          epoch: 1,
          digest: "sha256:e90211da",
          operationKey: "op:publish:4108:1",
          boundary: "Authority Journal → Independent Witness",
          utterance: "Anchor review packet for TSK-4108 with witness checkpoint and emit stable idempotent notice key.",
          why: "Mailbox commits the review packet with an independent witness anchor before notifying Owner.",
          senderActivity: "Anchored publication in journal; waiting for witness confirmation.",
          receiverActivity: "Committed packet sha256:e90211da to witness ledger and queuing Owner delivery.",
          payload: {
            packet_digest: "sha256:e90211da",
            witness_watermark: 9421,
            idempotent_notice_key: "notice:4108:1",
          },
        },
        {
          id: "m-111",
          seq: 11,
          timestamp: "10:02:48",
          from: "mailbox",
          to: "owner",
          category: "verification",
          channel: "packet.delivered",
          outcome: "verified",
          epoch: 1,
          digest: "sha256:e90211da",
          operationKey: "op:deliver:4108:1",
          boundary: "Independent Witness → Human Authority",
          utterance: "Review packet for TSK-4108 is ready for merge sign-off: verified diff, sensitivity proof, and Ed25519 receipt attached.",
          why: "Owner receives tamper-evident evidence bound to exact source, build, and verifier signatures.",
          senderActivity: "Delivered review packet TSK-4108; audit trail anchored.",
          receiverActivity: "Reviewing verified packet for TSK-4108 and ready to authorize conditional merge.",
          payload: {
            status: "READY_FOR_OWNER_SIGNOFF",
            verified_receipt: "sha256:c17b84fa",
            target_freshness: "CURRENT",
          },
        },
      ],
    },
    {
      id: "contradiction-hold",
      title: "Contradiction Hold & Repair",
      taskId: "TSK-4112",
      summary: "Verifier catches a vacuous check that passes on the buggy baseline, freezes delivery, and forces an Epoch 2 repair.",
      messages: [
        {
          id: "m-201",
          seq: 1,
          timestamp: "10:14:02",
          from: "owner",
          to: "controller",
          category: "directive",
          channel: "task.submit",
          outcome: "accepted",
          epoch: 1,
          digest: "sha256:14ab90e1",
          operationKey: "op:submit:4112:v1",
          boundary: "Human → Authority Journal",
          utterance: "Submit task TSK-4112: fix tombstone erasure check so non-owner tenants cannot purge foreign artifacts.",
          why: "High-risk custody boundary change enters through signed Owner submission.",
          senderActivity: "Submitted custody fix TSK-4112; monitoring verification gate.",
          receiverActivity: "Opened Epoch 1 and dispatched scope request to Planner.",
          payload: { task_id: "TSK-4112", sensitivity_required: true },
        },
        {
          id: "m-202",
          seq: 2,
          timestamp: "10:14:07",
          from: "planner",
          to: "solver",
          category: "handoff",
          channel: "contract.brief",
          outcome: "accepted",
          epoch: 1,
          digest: "sha256:29bc03f1",
          operationKey: "op:brief:4112:e1",
          boundary: "Control Plane → Untrusted Candidate",
          utterance: "Scope locked to ops/erasure.py. Note: Verifier will independently run negative tenant-spoof controls.",
          why: "Planner defines scope without leaking holdout or hidden verifier test vectors.",
          senderActivity: "Locked custody scope and handed off to Solver.",
          receiverActivity: "Requesting initial patch synthesis from Model Gateway.",
          payload: { target: "forgeproof/ops/erasure.py", holdout_redacted: true },
        },
        {
          id: "m-203",
          seq: 3,
          timestamp: "10:14:14",
          from: "solver",
          to: "controller",
          category: "handoff",
          channel: "candidate.propose",
          outcome: "accepted",
          epoch: 1,
          digest: "sha256:55f021a9",
          operationKey: "op:propose:4112:p1",
          boundary: "Untrusted Candidate → Authority Journal",
          utterance: "Proposing candidate p-4112-a with relaxed assertion helper. Claiming all local checks green.",
          why: "Controller ignores Solver's self-reported pass claim and routes directly to isolated build.",
          senderActivity: "Submitted candidate p-4112-a; waiting on verification.",
          receiverActivity: "Stripped unverified candidate claims and dispatched isolated build.",
          payload: { candidate_id: "p-4112-a", claimed_status_ignored: true },
        },
        {
          id: "m-204",
          seq: 4,
          timestamp: "10:14:21",
          from: "builder",
          to: "verifier",
          category: "verification",
          channel: "subject.handoff",
          outcome: "accepted",
          epoch: 1,
          digest: "sha256:77c4e092",
          operationKey: "op:subject:4112:s1",
          boundary: "Sandbox → Independent Verifier",
          utterance: "Built artifact sha256:77c4e092 cleanly in isolated sandbox; forwarding for sensitivity & negative tests.",
          why: "Build succeeded syntactically, but build success never implies semantic safety.",
          senderActivity: "Sandbox disposed; awaiting next dispatch.",
          receiverActivity: "Executing sensitivity baseline check against unpatched tree.",
          payload: { subject_digest: "sha256:77c4e092", build_ok: true },
        },
        {
          id: "m-205",
          seq: 5,
          timestamp: "10:14:28",
          from: "verifier",
          to: "controller",
          category: "block",
          channel: "contradiction.hold",
          outcome: "blocked",
          epoch: 1,
          digest: "sha256:dd019f44",
          operationKey: "op:hold:4112:c1",
          boundary: "Independent Verifier → Authority Journal",
          utterance: "HOLD TRIGGERED: candidate's check also passes against the known-buggy baseline, and cross-tenant erasure still succeeds. Receipt rejected.",
          why: "Sensitivity control catches vacuous or over-permissive checks before anything reaches Mailbox.",
          senderActivity: "Emitted signed CONTRADICTION_HOLD receipt; blocking delivery.",
          receiverActivity: "Froze Epoch 1 delivery, fenced old leases, and notifying Solver of rejection.",
          payload: {
            verdict: "CONTRADICTION_HOLD",
            baseline_control_passed_unexpectedly: true,
            cross_tenant_bypass_detected: true,
          },
        },
        {
          id: "m-206",
          seq: 6,
          timestamp: "10:14:33",
          from: "controller",
          to: "solver",
          category: "block",
          channel: "epoch.continue",
          outcome: "hold",
          epoch: 2,
          digest: "sha256:88a12d55",
          operationKey: "op:epoch:4112:e2",
          boundary: "Authority Journal → Untrusted Candidate",
          utterance: "Epoch 1 fenced and rejected due to contradiction hold. Opening Epoch 2: enforce explicit tenant_id match before tombstone write.",
          why: "Controller opens a fresh finite epoch so stale Epoch 1 grants can never race with repair work.",
          senderActivity: "Opened Epoch 2 and fenced all Epoch 1 execution grants.",
          receiverActivity: "Revising patch under Epoch 2 via Model Gateway to enforce tenant ownership.",
          payload: { previous_epoch: 1, active_epoch: 2, fenced_leases: ["lease-4112-e1"] },
        },
        {
          id: "m-207",
          seq: 7,
          timestamp: "10:14:40",
          from: "solver",
          to: "gateway",
          category: "handoff",
          channel: "model.infer",
          outcome: "accepted",
          epoch: 2,
          digest: "sha256:a412ee90",
          operationKey: "op:infer:4112:e2",
          boundary: "Untrusted Candidate → Broker Vault",
          utterance: "Repair erasure guard in ops/erasure.py so tenant mismatch fails closed before mutating tombstones.",
          why: "Gateway verifies the new Epoch 2 lease before proxying the repair call.",
          senderActivity: "Waiting on repaired patch synthesis under Epoch 2.",
          receiverActivity: "Validated Epoch 2 lease and streaming bounded repair diff.",
          payload: { lease_binding: { task_id: "TSK-4112", epoch_id: 2 } },
        },
        {
          id: "m-208",
          seq: 8,
          timestamp: "10:14:48",
          from: "builder",
          to: "verifier",
          category: "verification",
          channel: "subject.handoff",
          outcome: "verified",
          epoch: 2,
          digest: "sha256:bc8144a0",
          operationKey: "op:subject:4112:s2",
          boundary: "Sandbox → Independent Verifier",
          utterance: "Rebuilt Epoch 2 candidate p-4112-b from clean base. New immutable artifact digest sha256:bc8144a0 ready.",
          why: "Clean rebuild guarantees zero leftover state from the rejected Epoch 1 attempt.",
          senderActivity: "Completed clean Epoch 2 build and discarded sandbox.",
          receiverActivity: "Re-running sensitivity baseline and negative cross-tenant checks on Epoch 2 artifact.",
          payload: { candidate_id: "p-4112-b", subject_digest: "sha256:bc8144a0" },
        },
        {
          id: "m-209",
          seq: 9,
          timestamp: "10:14:55",
          from: "verifier",
          to: "mailbox",
          category: "verification",
          channel: "receipt.signed",
          outcome: "verified",
          epoch: 2,
          digest: "sha256:fe9201cc",
          operationKey: "op:receipt:4112:v2",
          boundary: "Independent Verifier → Independent Witness",
          utterance: "Epoch 2 verified: baseline fails as required, foreign-tenant purge fails closed, owner purge succeeds. Contradiction resolved.",
          why: "Fresh Ed25519 receipt clears the contradiction hold and anchors both the prior hold and clean pass.",
          senderActivity: "Signed Epoch 2 verification receipt; cleared hold state.",
          receiverActivity: "Anchored full Epoch 1→2 audit trail and delivering packet to Owner.",
          payload: { verdict: "VERIFIED", contradiction_cleared: true, epoch_id: 2 },
        },
      ],
    },
    {
      id: "authority-fence",
      title: "Revoked Key & Lease Fence",
      taskId: "TSK-4119",
      summary: "Stale worker attempts cross-task lease substitution with a revoked key; Controller and Witness fail closed until Owner rotates authority.",
      messages: [
        {
          id: "m-301",
          seq: 1,
          timestamp: "10:28:10",
          from: "solver",
          to: "gateway",
          category: "block",
          channel: "lease.claim",
          outcome: "blocked",
          epoch: 3,
          digest: "sha256:90aa11f2",
          operationKey: "op:claim:4119:spoof",
          boundary: "Untrusted Candidate → Broker Vault",
          utterance: "Attempting model dispatch for TSK-4119 while presenting a cached lease token issued for TSK-4108 (Epoch 1).",
          why: "Demonstrates strict (task_id, epoch_id) lease binding preventing cross-task privilege reuse.",
          senderActivity: "Attempted dispatch with mismatched task lease; request rejected.",
          receiverActivity: "BLOCKED request: lease task_id TSK-4108 does not match requested TSK-4119.",
          payload: {
            presented_lease_task: "TSK-4108",
            requested_task: "TSK-4119",
            decision: "DENY_CROSS_TASK_LEASE",
          },
        },
        {
          id: "m-302",
          seq: 2,
          timestamp: "10:28:14",
          from: "gateway",
          to: "controller",
          category: "block",
          channel: "security.alert",
          outcome: "blocked",
          epoch: 3,
          digest: "sha256:90aa11f2",
          operationKey: "op:alert:4119:1",
          boundary: "Broker Vault → Authority Journal",
          utterance: "Reporting cross-task lease substitution attempt from executor exec-07. Zero external provider traffic sent.",
          why: "Gateway fails closed before touching external credentials and records the security event in the journal.",
          senderActivity: "Quarantined executor session exec-07 and reported incident.",
          receiverActivity: "Freezing protected dispatch for TSK-4119 and checking witness watermark.",
          payload: { external_call_sent: false, executor_id: "exec-07" },
        },
        {
          id: "m-303",
          seq: 3,
          timestamp: "10:28:19",
          from: "verifier",
          to: "mailbox",
          category: "block",
          channel: "receipt.verify",
          outcome: "blocked",
          epoch: 3,
          digest: "sha256:71cd409a",
          operationKey: "op:revoked:4119:1",
          boundary: "Independent Verifier → Independent Witness",
          utterance: "Rejected receipt signed by revoked key ver-key-02. Witness confirms key revocation effective at watermark 9418.",
          why: "Revoked or expired Ed25519 keys are rejected fail-closed at every verification and delivery boundary.",
          senderActivity: "Refused signature from revoked key ver-key-02; awaiting rotated key.",
          receiverActivity: "Held publication frozen under witness watermark 9425.",
          payload: { key_id: "ver-key-02", status: "REVOKED", watermark: 9418 },
        },
        {
          id: "m-304",
          seq: 4,
          timestamp: "10:28:25",
          from: "controller",
          to: "owner",
          category: "directive",
          channel: "authority.freeze",
          outcome: "hold",
          epoch: 3,
          digest: "sha256:33ee78b1",
          operationKey: "op:freeze:4119:1",
          boundary: "Authority Journal → Human Authority",
          utterance: "Authority frozen for TSK-4119 after lease mismatch & revoked verifier key. Requesting Owner-signed incarnation & key rotation.",
          why: "Autonomous components cannot unfreeze authority or self-mint replacement trust roots.",
          senderActivity: "Waiting in fail-closed freeze for signed Owner recovery grant.",
          receiverActivity: "Auditing witness continuity and signing fresh Ed25519 key rotation.",
          payload: { state: "FROZEN", required_signer: "owner-ed25519-01" },
        },
        {
          id: "m-305",
          seq: 5,
          timestamp: "10:28:32",
          from: "owner",
          to: "controller",
          category: "directive",
          channel: "authority.rotate",
          outcome: "verified",
          epoch: 4,
          digest: "sha256:0f89c412",
          operationKey: "op:rotate:4119:e4",
          boundary: "Human Authority → Authority Journal",
          utterance: "Signed incarnation #4: revoked exec-07 permanently, activated verifier key ver-key-03, and authorized clean Epoch 4.",
          why: "Explicit Owner signature establishes a new authoritative incarnation and fences all prior epochs.",
          senderActivity: "Signed key rotation and Epoch 4 continuation.",
          receiverActivity: "Verified Owner signature, validated witness continuity, and resumed safe dispatch.",
          payload: { new_epoch: 4, active_verifier_key: "ver-key-03", revoked: ["exec-07", "ver-key-02"] },
        },
        {
          id: "m-306",
          seq: 6,
          timestamp: "10:28:39",
          from: "controller",
          to: "mailbox",
          category: "verification",
          channel: "witness.resume",
          outcome: "verified",
          epoch: 4,
          digest: "sha256:6b21a8e4",
          operationKey: "op:resume:4119:e4",
          boundary: "Authority Journal → Independent Witness",
          utterance: "Witness continuity confirmed through watermark 9426. Authority unfrozen under Epoch 4 with clean verifier root.",
          why: "Recovery only resumes after journal head, witness watermark, and required blobs all verify.",
          senderActivity: "Resumed normal operations under Epoch 4.",
          receiverActivity: "Anchored Epoch 4 recovery checkpoint; ready for new verified packets.",
          payload: { witness_watermark: 9426, authority_status: "ACTIVE" },
        },
      ],
    },
  ];
}

/**
 * Generates a realistic multi-agent conversation sequence for any custom task submitted by the user.
 */
export function buildCustomScenario(title, goal = "") {
  const cleanTitle = String(title || "").trim().slice(0, 80) || "Custom Verification Task";
  const cleanGoal = String(goal || "").trim().slice(0, 220) || `Implement and independently verify: ${cleanTitle}`;
  const num = 4200 + Math.floor(Math.random() * 700);
  const taskId = `TSK-${num}`;
  const slug = cleanTitle
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 28) || "custom-task";
  const id = `custom-${slug}-${num}`;
  const hashBase = Buffer.from(`${taskId}:${cleanTitle}`).toString("hex").slice(0, 8);

  const now = new Date();
  const fmtTime = (offsetSec) => {
    const d = new Date(now.getTime() + offsetSec * 1000);
    return d.toTimeString().slice(0, 8);
  };

  return {
    id,
    title: cleanTitle,
    taskId,
    summary: cleanGoal,
    custom: true,
    messages: [
      {
        id: `m-${num}-1`,
        seq: 1,
        timestamp: fmtTime(0),
        from: "owner",
        to: "controller",
        category: "directive",
        channel: "task.submit",
        outcome: "accepted",
        epoch: 1,
        digest: `sha256:${hashBase}`,
        operationKey: `op:submit:${num}:v1`,
        boundary: "Human → Authority Journal",
        utterance: `Submit ${taskId}: "${cleanTitle}". ${cleanGoal}`,
        why: "Owner records signed intent before any autonomous agent can act.",
        senderActivity: `Submitted signed task ${taskId}; waiting for verified delivery.`,
        receiverActivity: `Recorded ${taskId} in authority journal and opened Epoch 1.`,
        payload: { task_id: taskId, title: cleanTitle, epoch_id: 1 },
      },
      {
        id: `m-${num}-2`,
        seq: 2,
        timestamp: fmtTime(4),
        from: "controller",
        to: "planner",
        category: "handoff",
        channel: "scope.request",
        outcome: "accepted",
        epoch: 1,
        digest: `sha256:${hashBase}a1`,
        operationKey: `op:scope:${num}:e1`,
        boundary: "Authority → Read-Only Context",
        utterance: `Compute read-only scope contract and pinned base tree digest for ${taskId}.`,
        why: "Planner restricts file access and strips unrelated secrets before candidate execution.",
        senderActivity: `Awaiting scoped contract for ${taskId} from Planner.`,
        receiverActivity: `Identifying touched modules and verifying ACL classification for ${taskId}.`,
        payload: { task_id: taskId, mode: "read-only-context" },
      },
      {
        id: `m-${num}-3`,
        seq: 3,
        timestamp: fmtTime(9),
        from: "planner",
        to: "solver",
        category: "handoff",
        channel: "contract.brief",
        outcome: "accepted",
        epoch: 1,
        digest: `sha256:${hashBase}b2`,
        operationKey: `op:brief:${num}:e1`,
        boundary: "Control Plane → Untrusted Candidate",
        utterance: `Scoped brief ready for ${taskId}. Synthesize minimal diff without touching verifier tests or credentials.`,
        why: "Solver operates strictly inside the untrusted candidate plane.",
        senderActivity: `Handed off pinned contract for ${taskId}.`,
        receiverActivity: `Drafting candidate implementation for "${cleanTitle}".`,
        payload: { task_id: taskId, approval_power: "NONE" },
      },
      {
        id: `m-${num}-4`,
        seq: 4,
        timestamp: fmtTime(14),
        from: "solver",
        to: "gateway",
        category: "handoff",
        channel: "model.infer",
        outcome: "accepted",
        epoch: 1,
        digest: `sha256:${hashBase}c3`,
        operationKey: `op:infer:${num}:r1`,
        boundary: "Untrusted Candidate → Broker Vault",
        utterance: `Requesting bounded patch synthesis for ${taskId} under lease (${taskId}, epoch 1).`,
        why: "Model Gateway checks lease binding and injects broker-only credentials.",
        senderActivity: `Awaiting candidate diff from Model Gateway.`,
        receiverActivity: `Verifying pinned model route and streaming bounded completion for ${taskId}.`,
        payload: { task_id: taskId, lease_binding: { task_id: taskId, epoch_id: 1 } },
      },
      {
        id: `m-${num}-5`,
        seq: 5,
        timestamp: fmtTime(20),
        from: "solver",
        to: "controller",
        category: "handoff",
        channel: "candidate.propose",
        outcome: "accepted",
        epoch: 1,
        digest: `sha256:${hashBase}d4`,
        operationKey: `op:propose:${num}:p1`,
        boundary: "Untrusted Candidate → Authority Journal",
        utterance: `Candidate patch for ${taskId} ready. Requesting credential-free build and independent verification.`,
        why: "Controller validates scope bounds and dispatches Builder independently.",
        senderActivity: `Candidate patch submitted for ${taskId}; awaiting independent verdict.`,
        receiverActivity: `Dispatching isolated sandbox build for ${taskId}.`,
        payload: { task_id: taskId, self_approval_allowed: false },
      },
      {
        id: `m-${num}-6`,
        seq: 6,
        timestamp: fmtTime(26),
        from: "controller",
        to: "builder",
        category: "handoff",
        channel: "build.dispatch",
        outcome: "accepted",
        epoch: 1,
        digest: `sha256:${hashBase}e5`,
        operationKey: `op:build:${num}:b1`,
        boundary: "Authority → Ephemeral Sandbox",
        utterance: `Build ${taskId} patch inside ephemeral credential-free workspace and emit immutable digest.`,
        why: "Builder prevents path traversal, case collisions, and secret leakage.",
        senderActivity: `Monitoring isolated build worker for ${taskId}.`,
        receiverActivity: `Compiling and hashing isolated artifact for ${taskId}.`,
        payload: { task_id: taskId, sandbox: "credential-free" },
      },
      {
        id: `m-${num}-7`,
        seq: 7,
        timestamp: fmtTime(33),
        from: "builder",
        to: "verifier",
        category: "verification",
        channel: "subject.handoff",
        outcome: "verified",
        epoch: 1,
        digest: `sha256:${hashBase}f6`,
        operationKey: `op:subject:${num}:s1`,
        boundary: "Sandbox → Independent Verifier",
        utterance: `Built immutable subject sha256:${hashBase}f6 for ${taskId}. Handing off for independent sensitivity and regression checks.`,
        why: "Verifier never trusts Solver claims—only Builder's exact artifact digest.",
        senderActivity: `Disposed build sandbox for ${taskId}.`,
        receiverActivity: `Executing independent verification and sensitivity controls on ${taskId}.`,
        payload: { task_id: taskId, subject_digest: `sha256:${hashBase}f6` },
      },
      {
        id: `m-${num}-8`,
        seq: 8,
        timestamp: fmtTime(41),
        from: "verifier",
        to: "mailbox",
        category: "verification",
        channel: "receipt.signed",
        outcome: "verified",
        epoch: 1,
        digest: `sha256:${hashBase}99`,
        operationKey: `op:receipt:${num}:v1`,
        boundary: "Independent Verifier → Independent Witness",
        utterance: `Signed Ed25519 receipt for ${taskId}: sensitivity control passed, zero contradictions, artifact digest verified.`,
        why: "Signed verifier receipt unlocks witness-anchored Mailbox publication.",
        senderActivity: `Issued signed Ed25519 receipt for ${taskId}.`,
        receiverActivity: `Anchored verified packet for ${taskId} and notifying Owner.`,
        payload: { task_id: taskId, verdict: "VERIFIED", signature_alg: "RFC8032-Ed25519" },
      },
      {
        id: `m-${num}-9`,
        seq: 9,
        timestamp: fmtTime(45),
        from: "mailbox",
        to: "owner",
        category: "verification",
        channel: "packet.delivered",
        outcome: "verified",
        epoch: 1,
        digest: `sha256:${hashBase}99`,
        operationKey: `op:deliver:${num}:1`,
        boundary: "Independent Witness → Human Authority",
        utterance: `Verified review packet for ${taskId} ("${cleanTitle}") delivered and ready for merge approval.`,
        why: "Owner retains final merge sign-off with complete cryptographic evidence.",
        senderActivity: `Delivered verified packet for ${taskId}.`,
        receiverActivity: `Reviewing delivered packet for ${taskId}.`,
        payload: { task_id: taskId, status: "READY_FOR_OWNER_SIGNOFF" },
      },
    ],
  };
}

/**
 * Pure state class managing active scenario, playback cursor, agent activities,
 * communication edges, and filtering.
 */
export class AgentConversationEngine {
  constructor() {
    this.scenarios = createScenarioCatalog();
    this.activeScenarioId = this.scenarios[0].id;
    // Start with first 4 messages visible so the console immediately opens rich & alive,
    // with more messages ready to stream or step through!
    this.visibleCount = Math.min(4, this.getActiveScenario().messages.length);
  }

  getActiveScenario() {
    return this.scenarios.find((s) => s.id === this.activeScenarioId) || this.scenarios[0];
  }

  selectScenario(scenarioId, initialCount = 4) {
    const found = this.scenarios.find((s) => s.id === scenarioId);
    if (!found) {
      throw new Error(`Unknown scenario: ${scenarioId}`);
    }
    this.activeScenarioId = found.id;
    this.visibleCount = Math.max(1, Math.min(initialCount, found.messages.length));
    return this.getSnapshot();
  }

  dispatchCustomTask(title, goal = "") {
    const scenario = buildCustomScenario(title, goal);
    this.scenarios.unshift(scenario);
    this.activeScenarioId = scenario.id;
    this.visibleCount = 1;
    return this.getSnapshot();
  }

  stepNext() {
    const total = this.getActiveScenario().messages.length;
    if (this.visibleCount < total) {
      this.visibleCount += 1;
    }
    return this.getSnapshot();
  }

  stepPrev() {
    if (this.visibleCount > 1) {
      this.visibleCount -= 1;
    }
    return this.getSnapshot();
  }

  revealAll() {
    this.visibleCount = this.getActiveScenario().messages.length;
    return this.getSnapshot();
  }

  reset() {
    this.visibleCount = 1;
    return this.getSnapshot();
  }

  getSnapshot() {
    const scenario = this.getActiveScenario();
    const visibleMessages = scenario.messages.slice(0, this.visibleCount);
    const latestMessage = visibleMessages[visibleMessages.length - 1] || null;
    const agentStates = deriveAgentStates(visibleMessages);
    const edges = deriveCommunicationEdges(visibleMessages);

    return {
      scenarios: this.scenarios.map((s) => ({
        id: s.id,
        title: s.title,
        taskId: s.taskId,
        summary: s.summary,
        totalSteps: s.messages.length,
        custom: Boolean(s.custom),
      })),
      activeScenario: {
        id: scenario.id,
        title: scenario.title,
        taskId: scenario.taskId,
        summary: scenario.summary,
        totalSteps: scenario.messages.length,
        visibleCount: this.visibleCount,
        isComplete: this.visibleCount >= scenario.messages.length,
        currentEpoch: latestMessage ? latestMessage.epoch : 1,
      },
      agents: agentStates,
      trustZones: TRUST_ZONES,
      messages: visibleMessages,
      latestMessageId: latestMessage ? latestMessage.id : null,
      edges,
    };
  }
}

/**
 * Pure helper: derives what each agent is currently doing, its status, and
 * message counts based strictly on the visible conversation history.
 */
export function deriveAgentStates(visibleMessages) {
  const stateById = new Map();
  for (const agent of AGENTS) {
    stateById.set(agent.id, {
      ...agent,
      status: "idle",
      currentActivity: "Standing by for authorized work.",
      sentCount: 0,
      receivedCount: 0,
      lastMessageId: null,
      lastTimestamp: null,
      lastPartner: null,
    });
  }

  for (const msg of visibleMessages) {
    const sender = stateById.get(msg.from);
    const receiver = stateById.get(msg.to);
    if (sender) {
      sender.sentCount += 1;
      sender.currentActivity = msg.senderActivity;
      sender.lastMessageId = msg.id;
      sender.lastTimestamp = msg.timestamp;
      sender.lastPartner = msg.to;
      sender.status = msg.outcome === "blocked" ? "blocked" : "active";
    }
    if (receiver) {
      receiver.receivedCount += 1;
      receiver.currentActivity = msg.receiverActivity;
      receiver.lastMessageId = msg.id;
      receiver.lastTimestamp = msg.timestamp;
      receiver.lastPartner = msg.from;
      receiver.status =
        msg.outcome === "blocked"
          ? "blocked"
          : msg.outcome === "hold"
            ? "waiting"
            : "active";
    }
  }

  const latest = visibleMessages[visibleMessages.length - 1];
  if (latest) {
    const s = stateById.get(latest.from);
    const r = stateById.get(latest.to);
    if (s && latest.outcome !== "blocked") s.status = "talking";
    if (r && latest.outcome !== "blocked" && latest.outcome !== "hold") r.status = "talking";
  }

  return AGENTS.map((a) => stateById.get(a.id));
}

/**
 * Pure helper: aggregates directed communication links between agents.
 */
export function deriveCommunicationEdges(visibleMessages) {
  const edgeMap = new Map();
  const latest = visibleMessages[visibleMessages.length - 1] || null;

  for (const msg of visibleMessages) {
    const key = `${msg.from}->${msg.to}`;
    const existing = edgeMap.get(key);
    const isLatest = latest && latest.id === msg.id;
    if (existing) {
      existing.count += 1;
      existing.lastChannel = msg.channel;
      existing.lastOutcome = msg.outcome;
      existing.lastMessageId = msg.id;
      existing.isActive = existing.isActive || Boolean(isLatest);
    } else {
      edgeMap.set(key, {
        id: key,
        from: msg.from,
        to: msg.to,
        count: 1,
        lastChannel: msg.channel,
        lastOutcome: msg.outcome,
        lastMessageId: msg.id,
        isActive: Boolean(isLatest),
      });
    }
  }

  return Array.from(edgeMap.values());
}

/**
 * Pure filter helper usable on client & tests.
 */
export function filterMessages(messages, { agentId = "all", category = "all", query = "" } = {}) {
  const normalizedQuery = String(query || "").trim().toLowerCase();
  return messages.filter((msg) => {
    if (agentId && agentId !== "all" && msg.from !== agentId && msg.to !== agentId) {
      return false;
    }
    if (category && category !== "all" && msg.category !== category) {
      return false;
    }
    if (normalizedQuery) {
      const senderName = AGENT_MAP[msg.from]?.name.toLowerCase() || "";
      const receiverName = AGENT_MAP[msg.to]?.name.toLowerCase() || "";
      const haystack = [
        msg.utterance,
        msg.channel,
        msg.why,
        msg.boundary,
        msg.digest,
        senderName,
        receiverName,
      ]
        .join(" ")
        .toLowerCase();
      if (!haystack.includes(normalizedQuery)) {
        return false;
      }
    }
    return true;
  });
}
