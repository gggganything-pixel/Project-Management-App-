(function () {
    const fallbackConfig = {
        supabaseUrl: 'https://umdccvvyjyuepmzmqqfn.supabase.co',
        supabaseAnonKey: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6InVtZGNjdnZ5anl1ZXBtem1xcWZuIiwicm9sZSI6ImFub24iLCJpYXQiOjE3ODk1MjA5MTEsImV4cCI6MjEwNTA5NjkxMX0.oLe9xzu-JlpfKQ1oFhKnVUux5XxsgRNEz4btnzFmJqU',
        siteUrl: (window.location && window.location.origin) ? window.location.origin : ''
    };

    const runtimeConfig = Object.assign({}, fallbackConfig, window.__PROJECT_HUB_CONFIG__ || {});
    window.__PROJECT_HUB_CONFIG__ = runtimeConfig;

    window.getSupabaseConfig = function () {
        const config = window.__PROJECT_HUB_CONFIG__ || {};
        const url = (config.supabaseUrl || config.SUPABASE_URL || '').toString().trim();
        const anonKey = (config.supabaseAnonKey || config.SUPABASE_ANON_KEY || config.SUPABASE_KEY || '').toString().trim();
        const siteUrl = (config.siteUrl || config.SITE_URL || (window.location && window.location.origin) || '').toString().trim();

        return {
            url,
            anonKey,
            siteUrl
        };
    };

    // ─── Hybrid Mode: Supabase for Auth/Profiles + Local SQLite for App Data ─
    if (runtimeConfig.useSqlite && window.supabase && typeof window.supabase.createClient === 'function') {
        const originalCreateClient = window.supabase.createClient.bind(window.supabase);
        const resourceEndpoints = {
            projects: '/api/projects',
            team_members: '/api/team-members',
            project_shares: '/api/project-shares',
            tasks: '/api/tasks',
            task_comments: '/api/task-comments',
            milestones: '/api/milestones',
            issues: '/api/issues',
            diary_logs: '/api/diary-logs',
            weekly_reports: '/api/weekly-reports',
            project_reports: '/api/project-reports',
            payments: '/api/payments',
            audit_logs: '/api/audit-logs'
        };

        function createQueryBuilder(table, realClient) {
            const state = {
                table,
                operation: 'select',
                columns: '*',
                values: undefined,
                filters: [],
                order: [],
                limit: null,
                range: null,
                single: false,
                maybeSingle: false,
                onConflict: undefined
            };

            const builder = {
                select(columns) {
                    if (state.operation === 'select') {
                        state.columns = columns || '*';
                    }
                    return builder;
                },
                insert(values) {
                    state.operation = 'insert';
                    state.values = values;
                    return builder;
                },
                upsert(values, opts) {
                    state.operation = 'upsert';
                    state.values = values;
                    state.onConflict = opts && opts.onConflict;
                    return builder;
                },
                update(values) {
                    state.operation = 'update';
                    state.values = values;
                    return builder;
                },
                delete() {
                    state.operation = 'delete';
                    return builder;
                },
                eq(column, value) {
                    state.filters.push({ op: 'eq', column, value });
                    return builder;
                },
                neq(column, value) {
                    state.filters.push({ op: 'neq', column, value });
                    return builder;
                },
                ilike(column, value) {
                    state.filters.push({ op: 'ilike', column, value });
                    return builder;
                },
                in(column, value) {
                    state.filters.push({ op: 'in', column, value });
                    return builder;
                },
                is(column, value) {
                    state.filters.push({ op: 'is', column, value });
                    return builder;
                },
                order(column, opts) {
                    state.order.push({
                        column,
                        ascending: !opts || opts.ascending !== false
                    });
                    return builder;
                },
                limit(n) {
                    state.limit = n;
                    return builder;
                },
                range(from, to) {
                    state.range = [from, to];
                    return builder;
                },
                single() {
                    state.single = true;
                    return builder;
                },
                maybeSingle() {
                    state.maybeSingle = true;
                    return builder;
                },
                then(resolve, reject) {
                    return executeResourceQuery(state, realClient).then(resolve, reject);
                }
            };

            return builder;
        }

        async function readApiResponse(response) {
            let json = {};
            try {
                json = await response.json();
            } catch (error) {
                if (response.ok) throw error;
            }

            if (!response.ok && !json.error) {
                json.error = { message: `Request failed with status ${response.status}.` };
            }
            return {
                data: json.data !== undefined ? json.data : null,
                error: json.error || null,
                count: json.count
            };
        }

        async function executeResourceQuery(state, realClient) {
            const endpoint = resourceEndpoints[state.table];
            if (!endpoint) {
                return {
                    data: null,
                    error: { message: `Unsupported SQLite resource: ${state.table}` },
                    count: null
                };
            }

            const query = {
                columns: state.columns,
                filters: state.filters,
                order: state.order,
                limit: state.limit,
                range: state.range,
                single: state.single,
                maybeSingle: state.maybeSingle
            };
            const isSelect = state.operation === 'select';
            const projectRecords = Array.isArray(state.values) ? state.values : [state.values];
            const savesProjectMembers = state.table === 'projects' && !isSelect &&
                projectRecords.some((record) =>
                    record && typeof record === 'object' &&
                    Object.prototype.hasOwnProperty.call(record, 'team_members')
                );
            let path = endpoint;
            if (isSelect && state.table === 'projects') {
                path = '/api/projects/mine';
            } else if (savesProjectMembers) {
                path = '/api/projects/with-members';
            }
            const method = isSelect
                ? 'GET'
                : state.operation === 'insert' || state.operation === 'upsert'
                    ? 'POST'
                    : state.operation === 'update'
                        ? 'PATCH'
                        : state.operation === 'delete'
                            ? 'DELETE'
                            : null;
            if (!method) {
                return {
                    data: null,
                    error: { message: `Unsupported operation: ${state.operation}` },
                    count: null
                };
            }

            const url = new URL(path, window.location.origin);
            const headers = { Accept: 'application/json' };
            let body;
            if (isSelect) {
                url.searchParams.set('q', JSON.stringify(query));
            } else {
                body = JSON.stringify({
                    values: state.values,
                    filters: state.filters,
                    single: state.single,
                    maybeSingle: state.maybeSingle,
                    upsert: state.operation === 'upsert',
                    onConflict: state.onConflict
                });
                headers['Content-Type'] = 'application/json';
            }

            async function sendWithToken(token) {
                const requestHeaders = { ...headers };
                if (token) requestHeaders.Authorization = `Bearer ${token}`;
                return fetch(url.toString(), {
                    method,
                    headers: requestHeaders,
                    credentials: 'same-origin',
                    body
                });
            }

            const { data: sessionData, error: sessionError } = await realClient.auth.getSession();
            if (sessionError) {
                return { data: null, error: { message: sessionError.message }, count: null };
            }

            let response = await sendWithToken(sessionData && sessionData.session && sessionData.session.access_token);
            if (response.status === 401) {
                const refreshed = await realClient.auth.refreshSession();
                const refreshedSession = refreshed && refreshed.data && refreshed.data.session;
                if (!refreshedSession || refreshed.error) {
                    return readApiResponse(response);
                }
                response = await sendWithToken(refreshedSession.access_token);
            }
            return readApiResponse(response);
        }

        window.getApiMe = async function (client) {
            const auth = (client || window.db) && (client || window.db).auth;
            if (!auth) return { data: null, error: { message: 'Authentication client is unavailable.' } };
            const { data: sessionData, error: sessionError } = await auth.getSession();
            if (sessionError) return { data: null, error: { message: sessionError.message } };
            const session = sessionData && sessionData.session;
            let response = await fetch('/api/me', {
                headers: session && session.access_token
                    ? { Authorization: `Bearer ${session.access_token}` }
                    : {},
                credentials: 'same-origin'
            });
            if (response.status === 401) {
                const refreshed = await auth.refreshSession();
                const refreshedSession = refreshed && refreshed.data && refreshed.data.session;
                if (refreshedSession && !refreshed.error) {
                    response = await fetch('/api/me', {
                        headers: { Authorization: `Bearer ${refreshedSession.access_token}` },
                        credentials: 'same-origin'
                    });
                }
            }
            return readApiResponse(response);
        };

        window.supabase.createClient = function (url, key, options) {
            const realClient = originalCreateClient(url, key, options);
            return new Proxy(realClient, {
                get(target, prop) {
                    if (prop === 'from') {
                        return function (table) {
                            if (table === 'profiles') return realClient.from(table);
                            return createQueryBuilder(table, realClient);
                        };
                    }
                    const value = Reflect.get(target, prop);
                    return typeof value === 'function' ? value.bind(target) : value;
                }
            });
        };
    }

    window.resolveActiveProjectContext = async function (client) {
        const dbClient = client || window.db;
        if (!dbClient || typeof dbClient.from !== 'function') {
            throw new Error('Project data is unavailable. Please sign in again.');
        }

        const { data: projects, error } = await dbClient.from('projects')
            .select('*')
            .order('project_id', { ascending: true });
        if (error) throw error;

        const availableProjects = Array.isArray(projects) ? projects : [];
        if (availableProjects.length === 0) {
            throw new Error('No projects are available for this account.');
        }

        let activeProject = null;
        try {
            activeProject = JSON.parse(window.localStorage.getItem('active_project') || 'null');
        } catch {
            window.localStorage.removeItem('active_project');
        }

        const activeId = Number(activeProject && (activeProject.project_id || activeProject.id));
        let selectedProject = Number.isSafeInteger(activeId)
            ? availableProjects.find((project) => Number(project.project_id || project.id) === activeId)
            : null;

        if (!selectedProject && availableProjects.length === 1) {
            selectedProject = availableProjects[0];
        } else if (!selectedProject) {
            const options = availableProjects.map((project, index) => {
                const name = project.project_name || project.title || `Project ${index + 1}`;
                return `${index + 1}. ${name} (ID ${project.project_id || project.id})`;
            });
            if (typeof window.prompt !== 'function') {
                throw new Error('Choose a project from the dashboard before continuing.');
            }
            const choice = window.prompt(`Choose a project by number:\n${options.join('\n')}`);
            if (choice === null) {
                throw new Error('Project selection cancelled. Choose a project before continuing.');
            }
            const selectedIndex = Number(choice) - 1;
            if (!Number.isInteger(selectedIndex) || selectedIndex < 0 || selectedIndex >= availableProjects.length) {
                throw new Error('Invalid project selection. No changes were made.');
            }
            selectedProject = availableProjects[selectedIndex];
        }

        const projectId = Number(selectedProject.project_id || selectedProject.id);
        if (!Number.isSafeInteger(projectId) || projectId < 1) {
            throw new Error('The selected project has an invalid ID.');
        }
        const normalizedProject = {
            ...selectedProject,
            id: projectId,
            project_id: projectId,
            title: selectedProject.project_name || selectedProject.title || 'Project',
            description: selectedProject.description || '',
            status: selectedProject.status || 'Planning',
            progress: Number(selectedProject.progress) || 0
        };
        window.localStorage.setItem('active_project', JSON.stringify(normalizedProject));

        return { project: normalizedProject, projectId };
    };

})();
