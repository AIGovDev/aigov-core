-- Enterprise team layer (`/api/me`, `/api/assessments`, `/api/compliance-workflow*`).
--
-- Additive and backward-compatible: it creates only the four tables the team API reads and writes, and does not change any
-- existing table, including the Core ledger. Nothing here is destructive. Membership is granted by a database administrator;
-- the API never creates teams or memberships.
--
-- Apply before deploying a build that expects migration 11 (see docs/operations/enterprise-team-api.md).

create table if not exists public.teams (
    id uuid primary key,
    name text not null,
    created_at timestamptz not null default now()
);

create table if not exists public.team_members (
    team_id uuid not null references public.teams (id) on delete cascade,
    user_id uuid not null,
    role text not null,
    created_at timestamptz not null default now(),
    primary key (team_id, user_id)
);

create index if not exists team_members_user_idx on public.team_members (user_id, created_at);

create table if not exists public.assessments (
    id uuid primary key,
    team_id uuid not null references public.teams (id) on delete cascade,
    created_by uuid not null,
    created_at timestamptz not null default now(),
    status text not null default 'draft',
    system_name text,
    intended_purpose text,
    risk_class text
);

create index if not exists assessments_team_idx on public.assessments (team_id, created_at);

-- One workflow row per (team, run). The state machine is enforced by the API; the check constraint keeps the stored values
-- inside the documented set. This table is a review queue. It never writes to the audit ledger.
create table if not exists public.compliance_workflow (
    id uuid primary key default gen_random_uuid(),
    team_id uuid not null references public.teams (id) on delete cascade,
    run_id text not null,
    state text not null default 'pending_review'
        check (state in ('pending_review', 'approved', 'rejected', 'promotion_allowed', 'promotion_blocked')),
    created_by uuid not null,
    updated_by uuid,
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now(),
    unique (team_id, run_id)
);

create index if not exists compliance_workflow_team_state_idx on public.compliance_workflow (team_id, state, updated_at);
