// =============================================================================
// Project Hub - Central Auth Guard, Anti-Flash & Profile Authorization
// =============================================================================

(function () {
    var runtimeConfig = window.getSupabaseConfig ? window.getSupabaseConfig() : (window.__PROJECT_HUB_CONFIG__ || {});
    var SUPABASE_URL = runtimeConfig.url || '';
    var SUPABASE_ANON_KEY = runtimeConfig.anonKey || '';

    var currentPath = window.location.pathname.toLowerCase();
    var isPublicPage = currentPath.endsWith('index.html') ||
        currentPath.endsWith('/') ||
        currentPath.endsWith('/index') ||
        currentPath.endsWith('reset-password.html') ||
        currentPath.endsWith('/reset-password') ||
        currentPath.endsWith('forgot-password.html') ||
        currentPath.endsWith('/forgot-password') ||
        currentPath.endsWith('privacy.html') ||
        currentPath.endsWith('/privacy') ||
        currentPath.endsWith('terms.html') ||
        currentPath.endsWith('/terms');

    // If incoming URL has a password recovery token, redirect directly to reset-password.html
    var rawHash = window.location.hash || '';
    var rawSearch = window.location.search || '';
    if ((rawHash.indexOf('type=recovery') !== -1 || rawSearch.indexOf('type=recovery') !== -1) &&
        !currentPath.endsWith('reset-password.html') &&
        !currentPath.endsWith('/reset-password')) {
        window.location.replace('reset-password.html' + rawSearch + rawHash);
        return;
    }

    // ─── ASYNC AUTH PROMISE HANDSHAKE ─────────────────────────────────────────
    var _authResolve, _authReject;
    window.authReady = new Promise(function (resolve, reject) {
        _authResolve = resolve;
        _authReject = reject;
    });

    window.sanitizeHTML = function (str) {
        if (str === null || str === undefined) return '';
        var div = document.createElement('div');
        div.appendChild(document.createTextNode(String(str)));
        return div.innerHTML;
    };

    function renderAvatarImage(el, url, altText) {
        var img = document.createElement('img');
        img.src = url;
        img.alt = altText || 'Avatar';
        img.style.cssText = 'width:100%;height:100%;object-fit:cover;border-radius:50%;';
        el.textContent = '';
        el.appendChild(img);
    }

    window.ensureAuthenticated = function () {
        return window.authReady;
    };

    var postLoginPaths = [
        '/dashboard.html',
        '/project-dashboard.html',
        '/project-details.html',
        '/Project-report.html',
        '/tasks.html',
        '/task-board.html',
        '/add-diary-entry.html',
        '/add-task.html',
        '/team-members.html',
        '/milestones.html',
        '/issues.html',
        '/weekly-reports.html',
        '/audit-log.html',
        '/timeline.html',
        '/profile.html',
        '/user-management.html'
    ];

    function getPostLoginTarget(target) {
        try {
            var destination = new URL(target || 'dashboard.html', window.location.origin);
            var allowedPath = postLoginPaths.find(function (path) {
                return path.toLowerCase() === destination.pathname.toLowerCase();
            });
            if (destination.origin !== window.location.origin || !allowedPath) {
                return 'dashboard.html';
            }
            return allowedPath + destination.search + destination.hash;
        } catch (e) {
            return 'dashboard.html';
        }
    }

    function authTokenStorageKeys(storage) {
        var keys = [];
        for (var i = 0; i < storage.length; i++) {
            var key = storage.key(i);
            if (key && key.startsWith('sb-') && key.endsWith('-auth-token')) keys.push(key);
        }
        return keys;
    }

    window.setAuthStorageMode = function (rememberMe) {
        var other = rememberMe ? sessionStorage : localStorage;
        try {
            if (rememberMe) sessionStorage.removeItem('auth_storage_mode');
            else sessionStorage.setItem('auth_storage_mode', 'session');
            authTokenStorageKeys(other).forEach(function (key) {
                other.removeItem(key);
            });
        } catch (e) {
            console.warn('[AuthGuard] Could not update sign-in storage mode:', e);
        }
    };

    window.createSupabaseAuthStorage = function () {
        return {
            getItem: function (key) {
                var sessionOnly = sessionStorage.getItem('auth_storage_mode') === 'session';
                var primary = sessionOnly ? sessionStorage : localStorage;
                var secondary = sessionOnly ? localStorage : sessionStorage;
                return primary.getItem(key) || secondary.getItem(key);
            },
            setItem: function (key, value) {
                var sessionOnly = sessionStorage.getItem('auth_storage_mode') === 'session';
                var primary = sessionOnly ? sessionStorage : localStorage;
                var secondary = sessionOnly ? localStorage : sessionStorage;
                primary.setItem(key, value);
                secondary.removeItem(key);
            },
            removeItem: function (key) {
                localStorage.removeItem(key);
                sessionStorage.removeItem(key);
            }
        };
    };

    // ─── SESSION CHECK ────────────────────────────────────────────────────────
    function hasLikelySession() {
        try {
            // Check localStorage for persistent sessions
            for (var i = 0; i < localStorage.length; i++) {
                var k = localStorage.key(i);
                if (k && k.startsWith('sb-') && k.endsWith('-auth-token')) {
                    var val = localStorage.getItem(k);
                    if (val && val.includes('access_token')) return true;
                }
            }
            // Check sessionStorage for session-only logins (Remember me unchecked)
            for (var j = 0; j < sessionStorage.length; j++) {
                var sk = sessionStorage.key(j);
                if (sk && sk.startsWith('sb-') && sk.endsWith('-auth-token')) {
                    var sv = sessionStorage.getItem(sk);
                    if (sv && sv.includes('access_token')) return true;
                }
            }
        } catch (e) { }
        return false;
    }

    var isLikelyAuthenticated = hasLikelySession();

    // Hide only pages expected to redirect. Showing authenticated pages immediately
    // avoids a blank flash on every full-page navigation.
    var shouldHideUntilAuth = isPublicPage ? isLikelyAuthenticated : !isLikelyAuthenticated;
    var hideStyle = null;
    if (shouldHideUntilAuth) {
        hideStyle = document.createElement('style');
        hideStyle.id = 'auth-anti-flash';
        hideStyle.textContent = 'body { display: none !important; }';

        if (document.head) {
            document.head.appendChild(hideStyle);
        } else if (document.documentElement) {
            document.documentElement.appendChild(hideStyle);
        }
    }

    var pageRevealed = !shouldHideUntilAuth;
    function revealPage() {
        if (pageRevealed) return;
        pageRevealed = true;
        if (hideStyle && hideStyle.parentNode) {
            hideStyle.parentNode.removeChild(hideStyle);
            hideStyle = null;
        }
    }

    // Expose globally so each page's DOMContentLoaded can call it after cache render
    window.revealPage = revealPage;

    // Safety net: never leave the page permanently hidden
    var safetyTimer = setTimeout(function () {
        if (!pageRevealed) {
            console.warn('[AuthGuard] Safety timer fired — revealing page');
            revealPage();
        }
    }, isLikelyAuthenticated ? 2000 : 6000);

    // ─── SUPABASE CLIENT ─────────────────────────────────────────────────────
    if (SUPABASE_URL && SUPABASE_ANON_KEY && window.supabase && typeof window.supabase.createClient === 'function') {
        if (!window.db) {
            window.db = window.supabase.createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
                auth: { storage: window.createSupabaseAuthStorage() }
            });
        }
    } else if (!SUPABASE_URL || !SUPABASE_ANON_KEY) {
        console.warn('[AuthGuard] Missing Supabase runtime config. Set window.__PROJECT_HUB_CONFIG__ before loading auth-guard.js.');
    }

    window.getCurrentUser = async function () {
        if (!window.db) return null;
        try {
            var r = await window.db.auth.getUser();
            return r.error ? null : r.data.user;
        } catch (e) { return null; }
    };

    window.getSession = async function () {
        if (!window.db) return null;
        try {
            var r = await window.db.auth.getSession();
            return r.error ? null : r.data.session;
        } catch (e) { return null; }
    };

    // ─── ROLE GUARD: only PROJECT_MANAGER / ADMIN can edit ───────────────────
    // Every other role gets read-only pages. Exceptions: the Diary Log page
    // (add-diary-entry.html) and the Profile page (profile.html — each user
    // manages their own name / photo / password), which stay editable for all
    // roles. Enforcement is UI-level: mutating buttons/handlers are disabled
    // with an explanatory toast, and form submissions are blocked elsewhere.
    window.__userRole = null;
    window.isProjectManager = function () {
        return window.__userRole === 'PROJECT_MANAGER' || window.__userRole === 'ADMIN';
    };

    var ROLE_GUARD_EXEMPT_PAGES = [
        'index.html', 'forgot-password.html', 'reset-password.html',
        'privacy.html', 'terms.html', 'add-diary-entry.html', 'profile.html'
    ];
    function roleGuardIsExemptPage() {
        if (isPublicPage) return true;
        var path = (window.location.pathname || '').toLowerCase();
        if (!path || path === '/' || path.endsWith('/index')) return true;
        for (var i = 0; i < ROLE_GUARD_EXEMPT_PAGES.length; i++) {
            var p = ROLE_GUARD_EXEMPT_PAGES[i];
            if (path.slice(-p.length) === p) return true;
        }
        return false;
    }

    // onclick / onchange handler names that change data (matched by identifier)
    var ROLE_GUARD_BLOCKED_FNS = [
        'openEditPaymentModal', 'openEditPaymentFromHeader', 'openAddModal', 'openAddTaskModal',
        'openAddPaymentModal', 'openReportModal', 'openMemberModal', 'openModal',
        'markPaymentAsPaid', 'toggleMilestoneStatus', 'deleteTask', 'editTask', 'editMember',
        'deleteMember', 'removeAttachment', 'removeMemberRow', 'addMemberRow',
        'editReport', 'editMilestone', 'deleteReport', 'deletePaymentFromTable',
        'deleteMilestone', 'deleteCurrentInlinePayment', 'handleDeleteCurrentPayment',
        'handleRemovePhoto', 'handleFileSelected', 'handlePhotoUpload',
        "document.getElementById('file-upload')", "document.getElementById('profile-file-input')"
    ];

    // Visible labels that mean "change something" — fallback for controls wired
    // with addEventListener instead of inline onclick
    var ROLE_GUARD_TEXT_RE = /\b(add|create|new|edit|update|save|delete|remove|assign|invite|upload|submit|approve|reject|mark|complete)\b/i;

    function roleGuardToast(message) {
        var t = document.getElementById('role-guard-toast');
        if (!t) {
            t = document.createElement('div');
            t.id = 'role-guard-toast';
            t.style.cssText = 'position:fixed;bottom:26px;left:50%;transform:translateX(-50%);' +
                'background:#1e293b;color:#ffffff;padding:10px 20px;border-radius:9px;font-size:13px;' +
                'font-family:inherit;z-index:99999;box-shadow:0 10px 30px rgba(0,0,0,.28);' +
                'opacity:0;transition:opacity .25s;pointer-events:none;white-space:nowrap;';
            document.body.appendChild(t);
        }
        t.textContent = message;
        t.style.opacity = '1';
        clearTimeout(t._rgTimer);
        t._rgTimer = setTimeout(function () { t.style.opacity = '0'; }, 2400);
    }

    function roleGuardFirstIdentifier(attr) {
        var v = String(attr || '').trim();
        if (/^return\s+/i.test(v)) v = v.replace(/^return\s+/i, '');
        var m = v.match(/^([a-zA-Z_$][\w$]*)/);
        return m ? m[1] : v.split('(')[0].trim();
    }

    // Does this element trigger a data change? If it has an onclick/onchange
    // that is NOT in the blocked list we trust it (view/filter/nav stay clickable).
    function roleGuardMarksEdit(el) {
        if (el.getAttribute('data-role-guard') === '1') return true;
        var oc = el.getAttribute('onclick') || el.getAttribute('onchange') || '';
        if (oc) {
            var id = roleGuardFirstIdentifier(oc);
            if (ROLE_GUARD_BLOCKED_FNS.indexOf(id) >= 0) return true;
            for (var i = 0; i < ROLE_GUARD_BLOCKED_FNS.length; i++) {
                var fn = ROLE_GUARD_BLOCKED_FNS[i];
                if (fn.indexOf('(') >= 0) { // inline-statement patterns like document.getElementById('file-upload')
                    if (oc.indexOf(fn) === 0) return true;
                }
            }
            return false;
        }
        var txt = ((el.textContent || '') + ' ' + (el.value || '') + ' ' + (el.getAttribute('title') || ''));
        return ROLE_GUARD_TEXT_RE.test(txt);
    }

    function roleGuardMarkElement(el) {
        if (el.getAttribute('data-role-guard') === '1') return;
        el.setAttribute('data-role-guard', '1');
        try { if (el.disabled !== undefined && typeof el.disabled === 'boolean') el.disabled = true; } catch (e) { }
        el.style.opacity = '0.45';
        el.style.cursor = 'not-allowed';
        el.setAttribute('title', 'Only the Project Manager can edit');
    }

    function roleGuardScan(root) {
        if (!window.__userRole) return; // role not resolved yet — don't guess
        var isPM = window.isProjectManager();
        if (isPM) return;
        if (roleGuardIsExemptPage()) return;
        var scope = (root && root.querySelectorAll) ? root : document;
        try {
            scope.querySelectorAll('button, input[type="button"], input[type="submit"], select[onchange], a[href], [role="button"], [onclick], [onchange]')
                .forEach(function (el) {
                    if (roleGuardMarksEdit(el)) roleGuardMarkElement(el);
                });
        } catch (e) { }
    }

    window.applyRoleGuard = function () {
        roleGuardScan(document.body);
    };

    // Event-level enforcement (works even for handlers wired after the scan)
    document.addEventListener('click', function (e) {
        if (!window.__userRole || window.isProjectManager()) return;
        var target = e.target.closest ? e.target.closest('button, input[type="button"], input[type="submit"], select[onchange], a[href], [role="button"], [onclick], [onchange]') : null;
        if (!target) return;

        if (roleGuardIsExemptPage()) return;
        if (target.getAttribute('data-role-guard') === '1' || roleGuardMarksEdit(target)) {
            e.preventDefault();
            e.stopPropagation();
            roleGuardToast('Only the Project Manager can make changes.');
        }
    }, true);

    // onchange enforcement for selects wired to mutating handlers
    document.addEventListener('change', function (e) {
        if (!window.__userRole || window.isProjectManager() || roleGuardIsExemptPage()) return;
        var t = e.target;
        if (t && t.getAttribute && t.getAttribute('data-role-guard') === '1') {
            e.preventDefault();
            e.stopPropagation();
            roleGuardToast('Only the Project Manager can make changes.');
        }
    }, true);

    document.addEventListener('submit', function (e) {
        if (!window.__userRole || window.isProjectManager() || roleGuardIsExemptPage()) return;
        e.preventDefault();
        e.stopPropagation();
        roleGuardToast('Only the Project Manager can make changes.');
    }, true);

    // Re-scan whenever the page renders new content (lists, cards, modals...)
    document.addEventListener('DOMContentLoaded', function () {
        var rgObserver = new MutationObserver(function (mutations) {
            if (!window.__userRole || window.isProjectManager() || roleGuardIsExemptPage()) return;
            for (var i = 0; i < mutations.length; i++) {
                var added = mutations[i].addedNodes;
                for (var j = 0; j < added.length; j++) {
                    if (added[j].nodeType === 1) roleGuardScan(added[j]);
                }
            }
        });
        rgObserver.observe(document.documentElement, { childList: true, subtree: true });
        roleGuardScan(document.body);
    });

    // ─── PROFILE VERIFICATION & AUTO-PROVISIONING ────────────────────────────
    async function verifyUserProfile(user) {
        if (!user) return null;

        var name = (user.user_metadata && (user.user_metadata.full_name || user.user_metadata.name)) ||
            (user.email ? user.email.split('@')[0] : 'User');
        var requestedRole = String((user.user_metadata && user.user_metadata.role) || 'TEAM_MEMBER').toUpperCase();
        var role = ['ADMIN', 'PROJECT_MANAGER', 'TEAM_MEMBER'].indexOf(requestedRole) >= 0
            ? requestedRole
            : 'TEAM_MEMBER';
        var usernameBase = (user.email ? user.email.split('@')[0] : name)
            .toLowerCase()
            .replace(/[^a-z0-9_]/g, '_')
            .replace(/^_+|_+$/g, '')
            .slice(0, 24) || 'user';
        var profileData = {
            user_id: user.id,
            username: usernameBase + '_' + user.id.replace(/-/g, '').slice(0, 8),
            email: user.email || null,
            full_name: name,
            role: role
        };

        if (!window.db) return profileData;

        try {
            // 1. Read the database profile first. A cached role must never override
            //    an administrator's newer role assignment.
            var r1 = await window.db.from('profiles')
                .select('user_id, email, full_name, role')
                .eq('user_id', user.id).maybeSingle();
            if (r1.data) {
                var databaseRole = String(r1.data.role || '').toUpperCase();
                if (['ADMIN', 'PROJECT_MANAGER', 'TEAM_MEMBER'].indexOf(databaseRole) >= 0) {
                    r1.data.role = databaseRole;
                } else {
                    r1.data.role = 'TEAM_MEMBER';
                }
                try { sessionStorage.setItem('vp_' + user.id, JSON.stringify(r1.data)); } catch (e) { }
                try { sessionStorage.setItem('cached_user_role', r1.data.role); } catch (e) { }
                try { localStorage.setItem('cached_user_role', r1.data.role); } catch (e) { }
                try { localStorage.setItem('registered_user_' + user.id, 'true'); } catch (e) { }
                return r1.data;
            }

            // 2. Query profiles by email before using cached role data.
            if (user.email) {
                var r2 = await window.db.from('profiles')
                    .select('user_id, email, full_name, role')
                    .eq('email', user.email).maybeSingle();
                if (r2.data) {
                    var emailProfileRole = String(r2.data.role || '').toUpperCase();
                    r2.data.role = ['ADMIN', 'PROJECT_MANAGER', 'TEAM_MEMBER'].indexOf(emailProfileRole) >= 0
                        ? emailProfileRole
                        : 'TEAM_MEMBER';
                    window.db.from('profiles').update({ user_id: user.id }).eq('email', user.email).then(function () { }).catch(function () { });
                    try { sessionStorage.setItem('vp_' + user.id, JSON.stringify(r2.data)); } catch (e) { }
                    try { localStorage.setItem('registered_user_' + user.id, 'true'); } catch (e) { }
                    return r2.data;
                }
            }

            // 3. Session cache fallback only when no database profile is available.
            try {
                var raw = sessionStorage.getItem('vp_' + user.id);
                if (raw) {
                    var cached = JSON.parse(raw);
                    if (cached && cached.user_id === user.id) {
                        var cachedRole = String(cached.role || '').toUpperCase();
                        cached.role = ['ADMIN', 'PROJECT_MANAGER', 'TEAM_MEMBER'].indexOf(cachedRole) >= 0
                            ? cachedRole
                            : 'TEAM_MEMBER';
                        return cached;
                    }
                }
            } catch (e) { }

            // 4. Auto-provision missing profile row in Supabase database
            try {
                window.db.from('profiles').upsert([profileData], { onConflict: 'user_id' }).then(function (res) {
                    if (res.error) console.warn('[AuthGuard] Profile auto-provision notice:', res.error.message);
                }).catch(function (err) {
                    console.warn('[AuthGuard] Profile auto-provision error:', err);
                });
            } catch (err) {
                console.warn('[AuthGuard] Profile upsert notice:', err);
            }

            try { sessionStorage.setItem('vp_' + user.id, JSON.stringify(profileData)); } catch (e) { }
            try { localStorage.setItem('registered_user_' + user.id, 'true'); } catch (e) { }
            return profileData;
        } catch (e) {
            console.warn('[AuthGuard] verifyUserProfile notice:', e);
            try { sessionStorage.setItem('vp_' + user.id, JSON.stringify(profileData)); } catch (err) { }
            try { localStorage.setItem('registered_user_' + user.id, 'true'); } catch (err) { }
            return profileData;
        }
    }

    async function updateExistingUserProfile(user) {
        if (!user || !window.db) return;
        try {
            var name = (user.user_metadata && (user.user_metadata.full_name || user.user_metadata.name)) ||
                (user.email ? user.email.split('@')[0] : 'User');
            await window.db.from('profiles').update({ full_name: name }).eq('user_id', user.id);
        } catch (e) { }
    }

    async function registerNewUser(user) {
        if (!user || !window.db) return true;
        var name = (user.user_metadata && (user.user_metadata.full_name || user.user_metadata.name)) ||
            (user.email ? user.email.split('@')[0] : 'User');
        try { localStorage.setItem('registered_user_' + user.id, 'true'); } catch (e) { }
        var usernameBase = (user.email ? user.email.split('@')[0] : name)
            .toLowerCase()
            .replace(/[^a-z0-9_]/g, '_')
            .replace(/^_+|_+$/g, '')
            .slice(0, 24) || 'user';
        var username = usernameBase + '_' + user.id.replace(/-/g, '').slice(0, 8);
        try { await window.db.auth.updateUser({ data: { is_registered: true, full_name: name, role: role } }); } catch (e) { }
        try {
            var ins = await window.db.from('profiles').upsert({
                user_id: user.id,
                username: username,
                email: user.email || null,
                full_name: name,
                role: role
            }, { onConflict: 'user_id' });
            if (ins.error) console.warn('[AuthGuard] Profile registration notice:', ins.error.message);
        } catch (e) { }
        return true;
    }

    // ─── DOM UPDATES ─────────────────────────────────────────────────────────
    window.getUserDisplayName = function (user, profile) {
        var profileName = profile && typeof profile.full_name === 'string' ? profile.full_name.trim() : '';
        var metadata = user && user.user_metadata ? user.user_metadata : {};
        var metadataName = (metadata.full_name || metadata.name || '').trim();
        var emailName = user && user.email ? user.email.split('@')[0] : '';
        return profileName || metadataName || emailName || 'User';
    };

    function updateDOMUserInfo(user, profile) {
        if (!user) return;
        var email = user.email || '';
        var name = window.getUserDisplayName(user, profile);
        var avatar = (user.user_metadata && (user.user_metadata.avatar_url || user.user_metadata.picture)) || '';

        var userCache = sessionStorage.getItem('auth_storage_mode') === 'session' ? sessionStorage : localStorage;
        try { userCache.setItem('cached_user_email', email); } catch (e) { }
        try { userCache.setItem('cached_user_name', name); } catch (e) { }
        try { if (user && user.id) userCache.setItem('cached_user_id', user.id); } catch (e) { }

        document.querySelectorAll('#user-display-email, .user-email, .current-user-email')
            .forEach(function (el) { el.textContent = email; });
        document.querySelectorAll('#user-display-name, #sidebar-user-name, .user-name, .current-user-name, #user-name-display')
            .forEach(function (el) { el.textContent = name; });
        var customPic = null;
        if (user && user.id) {
            try { customPic = localStorage.getItem('profile_pic_' + user.id); } catch (e) { }
        }
        var photoUrl = customPic || avatar;
        if (photoUrl) {
            document.querySelectorAll('#user-avatar, .user-avatar-img, .header-avatar')
                .forEach(function (el) { if (el.tagName === 'IMG') el.src = photoUrl; });
            document.querySelectorAll('#avatar-circle, #user-avatar-circle, .avatar, .s-avatar, .sidebar-avatar')
                .forEach(function (el) {
                    if (el.tagName === 'IMG') {
                        el.src = photoUrl;
                    } else {
                        renderAvatarImage(el, photoUrl, 'Avatar');
                    }
                });
        } else {
            var initials = name.split(' ').map(function (p) { return p.charAt(0); }).join('').slice(0, 2).toUpperCase() || name.charAt(0).toUpperCase();
            document.querySelectorAll('#avatar-circle, #user-avatar-circle, .avatar, .s-avatar, .sidebar-avatar')
                .forEach(function (el) {
                    if (el.tagName !== 'IMG') {
                        el.textContent = initials;
                    }
                });
        }
    }

    function populateCachedUserInfo() {
        if (isPublicPage) return; // Do not apply cached user info on public login pages
        try {
            var email = sessionStorage.getItem('cached_user_email') || localStorage.getItem('cached_user_email') || '';
            var name = sessionStorage.getItem('cached_user_name') || localStorage.getItem('cached_user_name') || (email ? email.split('@')[0] : '');
            if (email) {
                document.querySelectorAll('#user-display-email, .user-email, .current-user-email')
                    .forEach(function (el) {
                        el.textContent = email;
                    });
            }
            if (name) {
                document.querySelectorAll('#user-display-name, #sidebar-user-name, .user-name, .current-user-name, #user-name-display')
                    .forEach(function (el) {
                        el.textContent = name;
                    });
                var cachedPic = null;
                try {
                    var cachedUserId = sessionStorage.getItem('cached_user_id') || localStorage.getItem('cached_user_id') || '';
                    if (cachedUserId) {
                        cachedPic = localStorage.getItem('profile_pic_' + cachedUserId);
                    }
                } catch (e) { }
                if (cachedPic) {
                    document.querySelectorAll('#avatar-circle, #user-avatar-circle, .avatar, .s-avatar, .sidebar-avatar')
                        .forEach(function (el) {
                            if (el.tagName === 'IMG') {
                                el.src = cachedPic;
                            } else {
                                renderAvatarImage(el, cachedPic, 'Avatar');
                            }
                        });
                } else {
                    var initials = name.split(' ').map(function (p) { return p.charAt(0); }).join('').slice(0, 2).toUpperCase() || name.charAt(0).toUpperCase();
                    document.querySelectorAll('#avatar-circle, #user-avatar-circle, .avatar, .s-avatar, .sidebar-avatar')
                        .forEach(function (el) {
                            if (el.tagName !== 'IMG') {
                                el.textContent = initials;
                            }
                        });
                }
            }
        } catch (e) { }
    }

    // ─── LOGOUT ──────────────────────────────────────────────────────────────
    function clearCachedProjectState() {
        try {
            localStorage.removeItem('active_project');
            localStorage.removeItem('cached_projects_list');
        } catch (e) { }
    }

    window.handleLogout = async function () {
        try { if (window.db) await window.db.auth.signOut(); } catch (e) { }
        clearCachedProjectState();
        try {
            localStorage.removeItem('cached_user_email');
            localStorage.removeItem('cached_user_name');
            localStorage.removeItem('cached_user_role');
            sessionStorage.removeItem('cached_user_role');
            localStorage.removeItem('cached_user_id');
            sessionStorage.removeItem('cached_user_id');
            localStorage.removeItem('supabase.auth.token');
            sessionStorage.clear();
        } catch (e) { }
        window.location.replace('index.html');
    };

    // ─── AUTH ENFORCEMENT ────────────────────────────────────────────────────
    // This runs in the background AFTER the page is already visible.
    // It silently verifies auth and redirects if invalid.
    var isVerifying = false;
    async function enforceAuth(session) {
        if (isVerifying) return;
        isVerifying = true;
        try {
            if (!session || !session.user) {
                var hasOAuth = (window.location.hash && (window.location.hash.includes('access_token') || window.location.hash.includes('error'))) ||
                    (window.location.search && (window.location.search.includes('code=') || window.location.search.includes('error=')));
                if (hasOAuth) {
                    // Wait for Supabase to process OAuth callback
                    setTimeout(async function () {
                        if (window.db) {
                            var r = await window.db.auth.getSession();
                            if (!r.data.session && !isPublicPage) window.location.replace('index.html');
                        }
                    }, 4000);
                    return;
                }
                if (!isPublicPage) {
                    if (_authReject) { _authReject(new Error('User not authenticated')); _authReject = null; }
                    sessionStorage.setItem('redirect_after_login', window.location.href);
                    window.location.replace('index.html');
                } else {
                    if (_authResolve) { _authResolve({ user: null, session: null, role: null }); _authResolve = null; }
                    revealPage(); // Not logged in on login page — show it
                }
                return;
            }

            var user = session.user;
            try {
                var cachedUserId = sessionStorage.getItem('cached_user_id') || localStorage.getItem('cached_user_id');
                if (cachedUserId && cachedUserId !== user.id) {
                    ['active_project', 'cached_projects_list', 'cached_user_email', 'cached_user_name', 'cached_user_role', 'cached_user_id']
                        .forEach(function (key) { localStorage.removeItem(key); });
                    ['cached_user_email', 'cached_user_name', 'cached_user_role', 'cached_user_id']
                        .forEach(function (key) { sessionStorage.removeItem(key); });
                    window.__userRole = null;
                    syncPrivilegedNavigationLink(null);
                }
            } catch (e) { }
            var record = await verifyUserProfile(user);

            // Resolve role for the guard and cache it for next page load
            window.__userRole = (record && record.role) || 'TEAM_MEMBER';
            try {
                (sessionStorage.getItem('auth_storage_mode') === 'session' ? sessionStorage : localStorage)
                    .setItem('cached_user_role', window.__userRole);
            } catch (e) { }
            applyRoleGuard();
            syncPrivilegedNavigationLink(window.__userRole);
            // Notify any page-level scripts that the real role is now known
            try { window.dispatchEvent(new CustomEvent('userroleresolved')); } catch (e) { }

            // Clean any stale error states
            try {
                localStorage.removeItem('auth_flow_mode');
                localStorage.removeItem('auth_login_error');
                sessionStorage.removeItem('auth_login_error');
            } catch (e) { }

            // Update UI elements across page
            updateDOMUserInfo(user, record);
            clearTimeout(safetyTimer);
            revealPage();
            updateExistingUserProfile(user);

            // Resolve global auth promise for page scripts
            if (_authResolve) {
                _authResolve({ user: user, session: session, role: window.__userRole, record: record });
                _authResolve = null;
            }

            // If on the login/landing page, navigate forward to dashboard
            if (isPublicPage) {
                var target = getPostLoginTarget(sessionStorage.getItem('redirect_after_login'));
                sessionStorage.removeItem('redirect_after_login');
                window.location.replace(target);
            }
        } finally {
            isVerifying = false;
        }
    }

    // ─── INIT ────────────────────────────────────────────────────────────────
    async function initAuth() {
        if (!window.db) {
            if (_authReject) { _authReject(new Error('Supabase not configured')); _authReject = null; }
            revealPage();
            return;
        }

        window.db.auth.onAuthStateChange(async function (event, session) {
            if (event === 'SIGNED_OUT') {
                clearCachedProjectState();
                if (!isPublicPage) window.location.replace('index.html');
            } else if (event === 'SIGNED_IN' || event === 'TOKEN_REFRESHED' || event === 'USER_UPDATED') {
                if (session && session.user) await enforceAuth(session);
            }
        });

        try {
            var r = await window.db.auth.getSession();
            await enforceAuth(r.data.session);
        } catch (err) {
            console.error('[AuthGuard] Session error:', err);
            if (_authReject) { _authReject(err); _authReject = null; }
            if (!isPublicPage) window.location.replace('index.html');
            else revealPage();
        }
    }

    function normalizeSidebarIcons() {
        var iconPaths = {
            'project-dashboard.html': 'M4 6a2 2 0 012-2h2a2 2 0 012 2v2a2 2 0 01-2 2H6a2 2 0 01-2-2V6zM14 6a2 2 0 012-2h2a2 2 0 012 2v2a2 2 0 01-2 2h-2a2 2 0 01-2-2V6zM4 16a2 2 0 012-2h2a2 2 0 012 2v2a2 2 0 01-2 2H6a2 2 0 01-2-2v-2zM14 16a2 2 0 012-2h2a2 2 0 012 2v2a2 2 0 01-2 2h-2a2 2 0 01-2-2v-2z',
            'project-details.html': 'M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z',
            'tasks.html': 'M9 5H7a2 2 0 00-2 2v12a2 2 0 002 2h10a2 2 0 002-2V7a2 2 0 00-2-2h-2M9 5a2 2 0 002 2h2a2 2 0 002-2M9 5a2 2 0 012-2h2a2 2 0 012 2m-6 9l2 2 4-4',
            'task-board.html': 'M3 4h7v16H3zM14 4h7v7h-7zM14 14h7v6h-7z',
            'milestones.html': 'M3 21v-4m0 0V5a2 2 0 012-2h6.5l1 1H21l-3 6 3 6h-8.5l-1-1H5a2 2 0 00-2 2z',
            'timeline.html': 'M8 7V3m8 4V3m-9 8h10M5 21h14a2 2 0 002-2V7a2 2 0 00-2-2H5a2 2 0 00-2 2v12a2 2 0 002 2z',
            'add-diary-entry.html': 'M12 6.253v13m0-13C10.832 5.477 9.246 5 7.5 5S4.168 5.477 3 6.253v13C4.168 18.477 5.754 18 7.5 18s3.332.477 4.5 1.253m0-13C13.168 5.477 14.754 5 16.5 5c1.747 0 3.332.477 4.5 1.253v13C19.832 18.477 18.247 18 16.5 18c-1.746 0-3.332.477-4.5 1.253',
            'team-members.html': 'M12 4.354a4 4 0 110 5.292M15 21H3v-1a6 6 0 0112 0v1zm0 0h6v-1a6 6 0 00-9-5.197M13 7a4 4 0 11-8 0 4 4 0 018 0z',
            'issues.html': 'M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z',
            'weekly-reports.html': 'M8 7V3m8 4V3m-9 8h10M5 21h14a2 2 0 002-2V7a2 2 0 00-2-2H5a2 2 0 00-2 2v12a2 2 0 002 2z',
            'project-report.html': 'M9 17v-2m3 2v-4m3 4v-6m2 10H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z',
            'audit-log.html': 'M9 5H7a2 2 0 00-2 2v12a2 2 0 002 2h10a2 2 0 002-2V7a2 2 0 00-2-2h-2M9 5a2 2 0 002 2h2a2 2 0 002-2M9 5a2 2 0 012-2h2a2 2 0 012 2m-3 7h3m-3 4h3m-6-4h.01M9 16h.01',
            'user-management.html': 'M16 21v-2a4 4 0 00-4-4H8a4 4 0 00-4 4v2m6-10a4 4 0 100-8 4 4 0 000 8zm7-3v6m3-3h-6'
        };
        var links = document.querySelectorAll('.nav-list a[href]');
        links.forEach(function (link) {
            var href = link.getAttribute('href') || '';
            var page = href.split(/[?#]/)[0].split('/').pop().toLowerCase();
            var pathData = iconPaths[page];
            var svg = link.querySelector('svg');
            if (!svg) return;

            svg.setAttribute('viewBox', '0 0 24 24');
            svg.setAttribute('fill', 'none');
            svg.setAttribute('stroke', 'currentColor');
            svg.setAttribute('stroke-width', '2');
            svg.setAttribute('stroke-linecap', 'round');
            svg.setAttribute('stroke-linejoin', 'round');
            if (!pathData) return;
            while (svg.firstChild) svg.removeChild(svg.firstChild);
            var path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
            path.setAttribute('d', pathData);
            svg.appendChild(path);
        });
    }

    function syncPrivilegedNavigationLink(role) {
        var hasAccess = role === 'ADMIN' || role === 'PROJECT_MANAGER';
        document.querySelectorAll('.nav-list').forEach(function (nav) {
            var existingLink = nav.querySelector('a[href$="user-management.html"]');
            if (!hasAccess) {
                var existingItem = existingLink && existingLink.closest('.nav-item');
                if (existingItem && existingItem.parentNode === nav) nav.removeChild(existingItem);
                return;
            }
            if (existingLink) {
                var currentItem = existingLink.closest('.nav-item');
                if (currentItem) currentItem.classList.toggle('active', currentPath.endsWith('/user-management.html'));
                return;
            }

            var item = document.createElement('li');
            item.className = 'nav-item';
            if (currentPath.endsWith('/user-management.html')) item.classList.add('active');

            var link = document.createElement('a');
            link.href = 'user-management.html';
            var icon = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
            icon.setAttribute('viewBox', '0 0 24 24');
            icon.setAttribute('fill', 'none');
            icon.setAttribute('stroke', 'currentColor');
            icon.setAttribute('stroke-width', '2');
            icon.setAttribute('stroke-linecap', 'round');
            icon.setAttribute('stroke-linejoin', 'round');
            var iconPath = document.createElementNS('http://www.w3.org/2000/svg', 'path');
            iconPath.setAttribute('d', 'M16 21v-2a4 4 0 00-4-4H8a4 4 0 00-4 4v2m6-10a4 4 0 100-8 4 4 0 000 8zm7-3v6m3-3h-6');
            icon.appendChild(iconPath);
            link.appendChild(icon);
            link.appendChild(document.createTextNode('User Management'));
            item.appendChild(link);

            var auditLink = nav.querySelector('a[href$="audit-log.html"]');
            var auditItem = auditLink && auditLink.closest('.nav-item');
            if (auditItem && auditItem.parentNode === nav) {
                auditItem.insertAdjacentElement('afterend', item);
            } else {
                nav.appendChild(item);
            }
        });
        normalizeSidebarIcons();
    }

    // ─── BOOTSTRAP ───────────────────────────────────────────────────────────
    function bootstrap() {
        normalizeSidebarIcons();

        if (SUPABASE_URL && SUPABASE_ANON_KEY && window.supabase && typeof window.supabase.createClient === 'function') {
            if (!window.db) {
                window.db = window.supabase.createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
                    auth: { storage: window.createSupabaseAuthStorage() }
                });
            }
        }

        populateCachedUserInfo();
        if (isLikelyAuthenticated) {
            var cachedRole = '';
            try {
                cachedRole = sessionStorage.getItem('cached_user_role') || localStorage.getItem('cached_user_role') || '';
            } catch (e) { }
            // This cache only avoids sidebar reflow; the API still verifies every privileged action.
            syncPrivilegedNavigationLink(String(cachedRole).toUpperCase());
        }

        // For authenticated users on protected pages:
        // Each page's own DOMContentLoaded handler calls window.revealPage() 
        // after rendering cached data. initAuth() runs in background.
        //
        // For unauthenticated users / login page: enforceAuth() calls revealPage().
        //
        // If this is the public login page and user is NOT authenticated, reveal now.
        if (isPublicPage && !isLikelyAuthenticated) {
            // Will be revealed by the login page's own script after setup
            // or by enforceAuth. Do nothing here — revealPage will be called.
        }

        initAuth();
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', bootstrap);
    } else {
        bootstrap();
    }
})();
