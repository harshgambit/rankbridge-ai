            for row in rows
        ]

    @app.get("/v1/integrations/bing-webmaster/schedules", dependencies=auth)
    def list_bing_schedules(principal: RequestPrincipal = Depends(authenticate)):
        require_browser_principal(principal)
        require_scope(principal, "audits:read")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="bing-webmaster/schedules-read/hour",
            setting="RANKBRIDGE_BING_SCHEDULE_READS_PER_HOUR",
            default=120,
            window_seconds=3600,
        )
        with _connect(db_path) as db:
            rows = db.execute(
                """SELECT id, site_url, lookback_days, frequency_hours, enabled,
                          next_run_at, last_run_at, last_error, created_at, updated_at
                   FROM bing_sync_schedules WHERE organization_id = ?
                   ORDER BY created_at DESC""",
                (principal.organization_id,),
            ).fetchall()
        return [{**dict(row), "enabled": bool(row["enabled"])} for row in rows]

    @app.post("/v1/integrations/bing-webmaster/schedules", status_code=201, dependencies=auth)
    def create_bing_schedule(
        payload: BingScheduleCreate,
        principal: RequestPrincipal = Depends(authenticate),
    ):
        require_browser_principal(principal)
        require_scope(principal, "audits:write")
        _apply_scoped_rate_limit(
            subject_type="operator" if principal.operator else "organization",
            subject_id="operator" if principal.operator else (
                principal.organization_id or principal.actor_user_id or "unknown"
            ),
            bucket="bing-schedule-mutations/hour",
            setting="RANKBRIDGE_BING_SCHEDULE_MUTATIONS_PER_HOUR",
            default=30,
            window_seconds=3600,
        )
        settings = bing_settings()
        from .bing_webmaster import get_bing_refresh_token