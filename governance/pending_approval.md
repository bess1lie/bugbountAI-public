# Pending Approval Queue

This file holds actions that require human confirmation before execution.
Agent appends requests; only human sets status to approved/rejected.

## Format of a request entry

```
## REQUEST <request_id>
- created_at:           <ISO timestamp>
- requesting_role:      <role name>
- target_asset:         <asset_id / host>
- proposed_action:      <description of the action>
- action_class:         <class from action_policy.json: active_poc_injection | ssrf | ...>
- scope_rationale:      <why agent believes this is in-scope, citing the specific rule from scope.json>
- evidence_summary:     <what evidence supports the hypothesis>
- risk_assessment:      <impact on third parties, reversibility, DoS potential>
- rollback_plan:        <how to undo if needed>
- alternatives_considered: <why weaker options were rejected>
- status:               pending
```

## Status values
- `pending`    — waiting for human decision (default on creation)
- `approved`   — human authorised; agent may proceed
- `rejected`   — human declined; agent must abandon
- `withdrawn`  — agent retracted the request (e.g. hypothesis collapsed before approval)

## Rules
- Agent MUST NOT execute the proposed action while status is `pending`.
- Agent MUST NOT self-set status to `approved`.
- Older requests than the scope validity window should be marked `withdrawn` by the agent.

---

Queue: (empty)- **passive_recon** | target: test.example.com | requested: 2026-07-04T14:56:13.382876+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-04T14:57:17.373827+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-04T14:59:21.122016+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-04T14:59:34.045961+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-04T15:00:07.358479+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-04T15:00:31.761830+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-04T15:01:50.535950+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-04T15:02:38.038825+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-04T15:03:09.850566+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-04T15:04:08.515080+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-04T15:04:29.373657+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-04T15:12:46.204243+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-04T15:13:09.546276+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-04T15:13:30.089026+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-04T15:14:30.920477+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-04T15:16:10.370764+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-04T15:16:41.526932+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-04T15:17:08.655341+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-04T15:18:32.368755+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-04T15:18:56.155323+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-04T15:19:37.918814+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-04T15:20:26.716753+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-04T15:21:11.252692+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-04T15:25:20.475879+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-05T09:47:45.367133+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-05T09:49:13.434608+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-05T09:50:41.626327+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-05T09:51:02.479603+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-05T09:51:44.136982+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-05T09:53:03.932907+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-05T09:55:35.417359+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-05T09:57:12.999984+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-05T10:07:27.266336+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-05T10:54:45.121320+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-05T11:00:35.677801+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-05T11:02:03.300225+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-05T11:05:27.702316+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-05T11:06:53.113503+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-05T11:08:07.106712+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-05T11:09:06.033536+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-05T11:11:22.899102+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-05T11:12:54.218369+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-05T11:14:19.389167+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-05T15:26:39.092974+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-05T16:16:26.512065+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-05T16:18:11.527285+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-05T16:19:44.004727+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-05T16:22:37.165098+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-05T16:30:48.663387+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-06T10:46:43.090662+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-06T10:47:46.801995+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-06T10:51:12.204828+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-07T08:25:58.936896+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-07T08:28:02.851582+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-07T08:41:03.296012+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-07T08:45:12.325719+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
- **passive_recon** | target: test.example.com | requested: 2026-07-09T10:57:39.682904+00:00 | reason: Action 'passive_recon' on 'test.example.com' requires human confirmation | status: pending
