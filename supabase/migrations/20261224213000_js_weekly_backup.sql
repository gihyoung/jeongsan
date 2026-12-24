-- 직영점 관리(js_*) 주간 자동 백업 (무료 요금제용)
-- 매주 월요일 03:00 KST (일요일 18:00 UTC) pg_cron 실행, 최근 8개 보관
-- 세션/티켓/PIN 테이블은 제외 (일시·민감 정보)

create extension if not exists pg_cron;

create schema if not exists backup;
revoke all on schema backup from public, anon, authenticated;

create table if not exists backup.js_backup_runs (
  id uuid primary key default gen_random_uuid(),
  created_at timestamptz not null default now(),
  status text not null check (status in ('running','success','failed')),
  table_counts jsonb not null default '{}'::jsonb,
  total_rows bigint not null default 0,
  error text
);

create table if not exists backup.js_snapshots (
  run_id uuid not null references backup.js_backup_runs(id) on delete cascade,
  table_name text not null,
  rows jsonb not null default '[]'::jsonb,
  primary key (run_id, table_name)
);

alter table backup.js_backup_runs enable row level security;
alter table backup.js_snapshots enable row level security;
revoke all on backup.js_backup_runs, backup.js_snapshots from public, anon, authenticated;

create or replace function backup.run_js_backup()
returns uuid
language plpgsql
security definer
set search_path = backup, public, pg_temp
as $$
declare
  v_run uuid;
  v_table text;
  v_rows jsonb;
  v_count bigint;
  v_counts jsonb := '{}'::jsonb;
  v_total bigint := 0;
  v_tables text[] := array[
    'js_brands','js_config','js_contracts','js_daily_sales','js_import_tx',
    'js_imports','js_invoices','js_pay_requests','js_payslips','js_rules',
    'js_settlements','js_store_info','js_stores','js_suppliers'
  ];
begin
  insert into backup.js_backup_runs(status) values ('running') returning id into v_run;
  begin
    foreach v_table in array v_tables loop
      if to_regclass('public.' || v_table) is null then
        continue;
      end if;
      execute format(
        'select coalesce(jsonb_agg(to_jsonb(t)), ''[]''::jsonb), count(*) from public.%I t',
        v_table
      ) into v_rows, v_count;
      insert into backup.js_snapshots(run_id, table_name, rows)
      values (v_run, v_table, v_rows);
      v_counts := v_counts || jsonb_build_object(v_table, v_count);
      v_total := v_total + v_count;
    end loop;

    update backup.js_backup_runs
       set status = 'success', table_counts = v_counts, total_rows = v_total
     where id = v_run;

    -- 최근 성공 8개만 보관
    delete from backup.js_backup_runs
     where status = 'success'
       and id not in (
         select id from backup.js_backup_runs
          where status = 'success'
          order by created_at desc
          limit 8
       );
    -- 실패 로그는 최근 20개만 보관
    delete from backup.js_backup_runs
     where status = 'failed'
       and id not in (
         select id from backup.js_backup_runs
          where status = 'failed'
          order by created_at desc
          limit 20
       );
  exception when others then
    update backup.js_backup_runs
       set status = 'failed', error = left(sqlerrm, 500)
     where id = v_run;
    raise;
  end;
  return v_run;
end;
$$;

revoke all on function backup.run_js_backup() from public, anon, authenticated;

-- 기존 동일 이름 스케줄 제거 후 등록 (멱등)
select cron.unschedule(jobid) from cron.job where jobname = 'js-weekly-backup';
select cron.schedule(
  'js-weekly-backup',
  '0 18 * * 0',
  $$select backup.run_js_backup()$$
);
