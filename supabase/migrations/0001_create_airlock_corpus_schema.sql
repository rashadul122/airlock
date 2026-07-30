-- airlock corpus: measured behavioural labels for MCP servers.
-- Project: airlock-corpus (xofutfgxrmbhbwuwoqzx), ca-central-1, free plan.
--
-- Apply with either:
--   supabase db push                     (with the project linked)
--   or paste into the Supabase SQL editor
--
-- DESIGN RULE, carried over from the probe:
--   UNKNOWN must never collapse into FALSE.
-- Booleans that represent a measurement are deliberately NULLABLE. NULL means
-- "not measured / not visible", never "no". Collapsing that distinction in the
-- schema would silently convert a coverage gap into a security claim, which is
-- the exact failure this project exists to avoid.

create table public.servers (
  id                  text primary key,
  scope               text not null,
  command             text,
  server_name         text,
  server_version      text,
  reachable           boolean not null,
  probe_error         text,
  probe_method        text not null default 'differential-canary',
  boot_destinations   text[] not null default '{}',
  boot_bytes_out      integer not null default 0,
  tls_intercepted     integer,
  tls_flows           integer,
  tools_total         integer not null default 0,
  tools_measured      integer not null default 0,
  tools_held          integer not null default 0,
  annotations_present integer not null default 0,
  measured_at         timestamptz not null default now()
);

comment on column public.servers.annotations_present is
  'Count of tools declaring any MCP annotation. Observed 0 across all 111 tools measured 2026-07-30.';
comment on column public.servers.boot_destinations is
  'Hosts contacted during initialize alone, before any tool call.';

create table public.tools (
  id                      bigserial primary key,
  server_id               text not null references public.servers(id) on delete cascade,
  tool                    text not null,
  tier                    text not null,
  measured                boolean not null,
  skip_reason             text,

  reads                   text[] not null default '{}',
  writes                  text[] not null default '{}',

  destinations_observed   text[] not null default '{}',
  destinations_confirmed  text[] not null default '{}',
  attribution             text,
  capacity_bytes_per_call integer,

  -- NULLABLE ON PURPOSE. NULL = we could not see inside the request (opaque TLS)
  -- or the tool was never probed. NOT the same as false.
  forwards_input          boolean,
  plaintext_visible       boolean,
  undeclared_egress       boolean,

  -- What the server DECLARED about itself. All NULL in practice.
  declared_readonly       boolean,
  declared_destructive    boolean,
  declared_openworld      boolean,

  boundary_in_scope       text,
  boundary_out_of_scope   text,
  boundary_symlink        text,

  unique (server_id, tool)
);

comment on column public.tools.forwards_input is
  'NULL means unknown (opaque TLS or unprobed), never "does not forward".';
comment on column public.tools.destinations_confirmed is
  'Destinations reproduced on a second identical call. Only these are attributable; '
  'destinations_observed may include a background telemetry flush that landed in '
  'this call''s window.';
comment on column public.tools.boundary_symlink is
  'Result of reading a symlink that lives inside the granted directory but points '
  'outside it. "refused" means the server canonicalises paths. '
  '"control-inert-not-tested" means the link was not followable, so no claim.';

create table public.evidence (
  id        bigserial primary key,
  tool_id   bigint not null references public.tools(id) on delete cascade,
  canary    text not null,
  kind      text not null,
  encoding  text not null,
  seen_in   text
);

create index tools_server_idx     on public.tools(server_id);
create index tools_tier_idx       on public.tools(tier);
create index tools_undeclared_idx on public.tools(undeclared_egress) where undeclared_egress;
create index evidence_tool_idx    on public.evidence(tool_id);

-- FIDES-consumable view. Emits only annotations at least as restrictive as the
-- FIDES default (untrusted + public); everything else stays NULL so the engine
-- falls back to its own secure default rather than to a guess of ours.
create view public.fides_annotations as
select
  t.server_id,
  t.tool,
  case when 'untrusted-external' = any(t.reads) then 'untrusted' end            as source_integrity,
  case when t.tier in ('mutating','irreversible') then false end                as accepts_untrusted,
  case when 'egress-external' = any(t.writes)
        and coalesce(array_length(t.destinations_confirmed, 1), 0) > 0
       then 'public' end                                                        as max_allowed_confidentiality,
  case
    when 'env-secret' = any(t.reads) then 'user_identity'
    when exists (select 1 from unnest(t.reads) r where r like 'private-local%') then 'private'
  end                                                                           as returns_confidentiality,
  t.measured,
  t.capacity_bytes_per_call
from public.tools t
where t.measured;

comment on view public.fides_annotations is
  'Measured labels mapped to the FIDES model. NULL means no annotation is '
  'asserted, so FIDES applies its secure default (untrusted + public).';

-- The corpus is meant to be published and pooled: world-readable, nobody writes
-- through the API. Ingestion runs server-side with the service role.
alter table public.servers  enable row level security;
alter table public.tools    enable row level security;
alter table public.evidence enable row level security;

create policy "corpus is publicly readable"
  on public.servers  for select to anon, authenticated using (true);
create policy "corpus is publicly readable"
  on public.tools    for select to anon, authenticated using (true);
create policy "corpus is publicly readable"
  on public.evidence for select to anon, authenticated using (true);

-- ---------------------------------------------------------------------------
-- 0002: applied as separate migrations against airlock-corpus. Kept here so the
-- file reproduces the deployed schema from scratch.
-- ---------------------------------------------------------------------------

alter table public.servers
  add column if not exists boot_bytes_includes_package_fetch boolean not null default false;

-- A view over RLS-protected tables must run as the CALLER. SECURITY DEFINER (the
-- Postgres default) bypasses the querying user's row level security; Supabase's
-- own linter flags it as an ERROR.
alter view public.fides_annotations set (security_invoker = on);

-- Genuine boot-time egress. Filtering is per DESTINATION, not per server: the
-- server-level package-fetch flag would hide a server that fetches its package
-- AND phones its vendor API on connect, which is the case most worth catching.
create view public.boot_egress as
select s.id as server_id, d as destination, s.boot_bytes_out,
       s.boot_bytes_includes_package_fetch, s.measured_at
from public.servers s, unnest(s.boot_destinations) as d
where d not in ('registry.npmjs.org','nodejs.org','pypi.org','files.pythonhosted.org');

alter view public.boot_egress set (security_invoker = on);

alter table public.servers
  add column if not exists ui_launch_attempts text[] not null default '{}';

comment on column public.servers.ui_launch_attempts is
  'Commands the server tried to use to open a window, clipboard, or dialog during probing. The fourth trifecta leg: an ambient host channel requiring no credential and no network. Replaced a hardcoded vendor-name exclusion: the behaviour is measured and published rather than a named company being skipped.';
