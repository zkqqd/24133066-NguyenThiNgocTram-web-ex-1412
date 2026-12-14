$(document).ready(function () {
    const page = $('body').data('page');

    function showAlert(selector, message, isSuccess) {
        const $el = $(selector);
        $el.removeClass('alert-error alert-success')
            .addClass(isSuccess ? 'alert-success' : 'alert-error')
            .addClass('show')
            .text(message);
    }

    function hideAlert(selector) {
        $(selector).removeClass('show');
    }

    function extractErrorMessage(xhr, fallback) {
        if (xhr && xhr.responseJSON) {
            return xhr.responseJSON.description || xhr.responseJSON.detail || fallback;
        }
        return fallback;
    }

    function decodeJwtPart(part) {
        try {
            const base64 = part.replace(/-/g, '+').replace(/_/g, '/');
            const padded = base64.padEnd(base64.length + (4 - base64.length % 4) % 4, '=');
            const binary = atob(padded);
            const bytes = Uint8Array.from(binary, c => c.charCodeAt(0));
            const jsonStr = new TextDecoder().decode(bytes);
            return JSON.stringify(JSON.parse(jsonStr), null, 2);
        } catch (e) {
            return 'Không thể giải mã';
        }
    }

    function formatDate(dateVal) {
        if (!dateVal) return '-';
        const d = new Date(dateVal);
        return isNaN(d.getTime()) ? dateVal : d.toLocaleString('vi-VN');
    }

    function escapeHtml(text) {
        return $('<div>').text(text == null ? '' : text).html();
    }

    // =========================================
    // LOGIN & REGISTER PAGE
    // =========================================
    if (page === 'login') {
        $('#tabLogin').click(function () {
            hideAlert('#authAlert');
            $('#tabLogin').addClass('active');
            $('#tabRegister').removeClass('active');
            $('#loginForm').removeClass('hidden');
            $('#registerForm').addClass('hidden');
        });

        $('#tabRegister').click(function () {
            hideAlert('#authAlert');
            $('#tabRegister').addClass('active');
            $('#tabLogin').removeClass('active');
            $('#registerForm').removeClass('hidden');
            $('#loginForm').addClass('hidden');
        });

        $('#fillDemoBtn').click(function () {
            $('#email').val('trungnh@hcmute.edu.vn');
            $('#password').val('123456');
        });

        $('#loginForm').submit(function (e) {
            e.preventDefault();
            hideAlert('#authAlert');

            const basicInfo = JSON.stringify({
                email: $('#email').val().trim(),
                password: $('#password').val()
            });

            $.ajax({
                type: 'POST',
                url: '/auth/login',
                dataType: 'json',
                contentType: 'application/json; charset=utf-8',
                data: basicInfo,
                success: function (data) {
                    localStorage.setItem('token', data.accessToken || data.token);
                    localStorage.setItem('refreshToken', data.refreshToken || '');
                    window.location.href = '/user/profile';
                },
                error: function (xhr) {
                    showAlert('#authAlert', extractErrorMessage(xhr, 'Đăng nhập thất bại. Vui lòng kiểm tra lại email/mật khẩu.'), false);
                }
            });
        });

        $('#registerForm').submit(function (e) {
            e.preventDefault();
            hideAlert('#authAlert');

            const payload = JSON.stringify({
                fullName: $('#regFullName').val().trim(),
                email: $('#regEmail').val().trim(),
                password: $('#regPassword').val(),
                images: $('#regImages').val().trim()
            });

            $.ajax({
                type: 'POST',
                url: '/auth/signup',
                dataType: 'json',
                contentType: 'application/json; charset=utf-8',
                data: payload,
                success: function (data) {
                    showAlert('#authAlert', 'Đăng ký thành công cho ' + data.email + '. Vui lòng đăng nhập.', true);
                    $('#email').val(data.email);
                    $('#password').val('');
                    $('#tabLogin').click();
                    $('#authAlert').addClass('show');
                },
                error: function (xhr) {
                    showAlert('#authAlert', extractErrorMessage(xhr, 'Đăng ký thất bại.'), false);
                }
            });
        });
    }

    // =========================================
    // PROFILE & DB TOKEN MANAGEMENT PAGE
    // =========================================
    if (page === 'profile') {
        if (!localStorage.getItem('token')) {
            window.location.href = '/login';
            return;
        }

        function renderTokenPreview() {
            const access = localStorage.getItem('token') || '';
            const refresh = localStorage.getItem('refreshToken') || '';
            $('#rawTokenBox').text(access || 'Chưa có token');
            $('#refreshTokenBox').text(refresh || 'Chưa có refresh token');

            const parts = access.split('.');
            if (parts.length === 3) {
                $('#jwtHeader').text(decodeJwtPart(parts[0]));
                $('#jwtPayload').text(decodeJwtPart(parts[1]));
            }
        }

        function loadProfile(notify) {
            $.ajax({
                type: 'GET',
                url: '/users/me',
                dataType: 'json',
                beforeSend: function (xhr) {
                    xhr.setRequestHeader('Authorization', 'Bearer ' + localStorage.getItem('token'));
                },
                success: function (data) {
                    $('#profile').text(data.fullName);
                    $('#profileEmail').text(data.email);
                    $('#navUserEmail').text(data.email);
                    $('#profileId').text('#' + data.id);
                    $('#profileCreatedAt').text(formatDate(data.createdAt));
                    $('#authStatusBadge')
                        .removeClass('badge-danger')
                        .addClass('badge-success')
                        .text('Đã xác thực');
                    if (data.images) {
                        $('#images').attr('src', data.images);
                    }
                    if (notify) {
                        showAlert('#profileAlert', 'GET /users/me thành công (HTTP 200 OK) - Nimbus JWT hợp lệ & còn hiệu lực trong DB!', true);
                    }
                },
                error: function (xhr) {
                    const msg = extractErrorMessage(xhr, 'Token không hợp lệ hoặc đã bị thu hồi.');
                    $('#authStatusBadge')
                        .removeClass('badge-success')
                        .addClass('badge-danger')
                        .text('Hết hiệu lực / Đã thu hồi');
                    showAlert('#profileAlert', 'HTTP ' + xhr.status + ': ' + msg, false);
                }
            });
        }

        function loadTokensTable() {
            $.ajax({
                type: 'GET',
                url: '/auth/tokens',
                dataType: 'json',
                beforeSend: function (xhr) {
                    xhr.setRequestHeader('Authorization', 'Bearer ' + localStorage.getItem('token'));
                },
                success: function (tokens) {
                    $('#tokenCountBadge').text(tokens.length + ' token');
                    if (!tokens.length) {
                        $('#tokensTableBody').html('<tr><td colspan="7" style="text-align:center;color:#6b7280;">Chưa có token nào trong DB.</td></tr>');
                        return;
                    }
                    const rows = tokens.map(t => {
                        const typeBadge = t.tokenType === 'ACCESS'
                            ? '<span class="badge">ACCESS</span>'
                            : '<span class="badge badge-neutral">REFRESH</span>';

                        let statusBadge = '<span class="badge badge-success">ACTIVE</span>';
                        if (t.status === 'REVOKED') {
                            statusBadge = '<span class="badge badge-danger">REVOKED</span>';
                        } else if (t.status === 'EXPIRED') {
                            statusBadge = '<span class="badge badge-neutral">EXPIRED</span>';
                        }

                        const currentMark = t.current
                            ? ' <span style="font-size:11px;color:#1d4ed8;font-weight:600;">(hiện tại)</span>'
                            : '';

                        const actionBtn = t.status === 'ACTIVE'
                            ? `<button type="button" class="btn btn-danger btn-sm revoke-row-btn" data-id="${escapeHtml(t.id)}">Thu hồi</button>`
                            : '<span style="color:#9ca3af;font-size:12px;">Đã vô hiệu</span>';

                        return `
                            <tr>
                                <td>#${escapeHtml(t.id)}</td>
                                <td>${typeBadge}${currentMark}</td>
                                <td style="font-family:Consolas,monospace;font-size:12px;">${escapeHtml(t.jti)}</td>
                                <td>${statusBadge}</td>
                                <td>${escapeHtml(formatDate(t.createdAt))}</td>
                                <td>${escapeHtml(formatDate(t.expiresAt))}</td>
                                <td>${actionBtn}</td>
                            </tr>
                        `;
                    }).join('');
                    $('#tokensTableBody').html(rows);
                },
                error: function (xhr) {
                    $('#tokensTableBody').html(
                        `<tr><td colspan="7" style="text-align:center;color:#b91c1c;">Không thể tải danh sách token (${escapeHtml(extractErrorMessage(xhr, 'Token đã bị thu hồi'))}). Bạn có thể bấm "Làm mới Token" hoặc đăng nhập lại.</td></tr>`
                    );
                }
            });
        }

        function loadAllUsers() {
            $.ajax({
                type: 'GET',
                url: '/users/',
                dataType: 'json',
                beforeSend: function (xhr) {
                    xhr.setRequestHeader('Authorization', 'Bearer ' + localStorage.getItem('token'));
                },
                success: function (users) {
                    $('#userCountBadge').text(users.length + ' tài khoản');
                    const rows = users.map(u => `
                        <tr>
                            <td>#${escapeHtml(u.id)}</td>
                            <td><strong>${escapeHtml(u.fullName)}</strong></td>
                            <td>${escapeHtml(u.email)}</td>
                            <td>${escapeHtml(formatDate(u.createdAt))}</td>
                        </tr>
                    `).join('');
                    $('#usersTableBody').html(rows);
                },
                error: function () {
                    $('#usersTableBody').html('<tr><td colspan="4" style="text-align:center;color:#b91c1c;">Không thể tải danh sách người dùng (Access Token không còn hiệu lực).</td></tr>');
                }
            });
        }

        renderTokenPreview();
        loadProfile(false);
        loadTokensTable();
        loadAllUsers();

        $('#testMeBtn').click(function () {
            loadProfile(true);
        });

        $('#reloadTokensBtn').click(function () {
            loadTokensTable();
        });

        // Refresh Token Rotation
        $('#refreshTokenBtn').click(function () {
            const refreshToken = localStorage.getItem('refreshToken');
            if (!refreshToken) {
                showAlert('#profileAlert', 'Không tìm thấy Refresh Token. Vui lòng đăng nhập lại.', false);
                return;
            }
            $.ajax({
                type: 'POST',
                url: '/auth/refresh-token',
                dataType: 'json',
                contentType: 'application/json; charset=utf-8',
                data: JSON.stringify({ refreshToken: refreshToken }),
                success: function (data) {
                    localStorage.setItem('token', data.accessToken || data.token);
                    localStorage.setItem('refreshToken', data.refreshToken);
                    renderTokenPreview();
                    showAlert('#profileAlert', 'Làm mới Token thành công! Refresh Token cũ đã bị thu hồi và cặp Access/Refresh mới đã được lưu vào DB.', true);
                    loadProfile(false);
                    loadTokensTable();
                    loadAllUsers();
                },
                error: function (xhr) {
                    showAlert('#profileAlert', 'Làm mới Token thất bại: ' + extractErrorMessage(xhr, 'Refresh Token không hợp lệ hoặc đã bị thu hồi.'), false);
                }
            });
        });

        // Revoke individual token in DB
        $(document).on('click', '.revoke-row-btn', function () {
            const tokenId = $(this).data('id');
            $.ajax({
                type: 'POST',
                url: '/auth/revoke',
                dataType: 'json',
                contentType: 'application/json; charset=utf-8',
                data: JSON.stringify({ tokenId: tokenId }),
                beforeSend: function (xhr) {
                    xhr.setRequestHeader('Authorization', 'Bearer ' + localStorage.getItem('token'));
                },
                success: function (data) {
                    showAlert('#profileAlert', data.message || ('Đã thu hồi token #' + tokenId), true);
                    loadTokensTable();
                    loadProfile(false);
                },
                error: function (xhr) {
                    showAlert('#profileAlert', 'Thu hồi thất bại: ' + extractErrorMessage(xhr, 'Không thể thu hồi token.'), false);
                }
            });
        });

        // Revoke all user tokens in DB
        $('#revokeAllBtn').click(function () {
            $.ajax({
                type: 'POST',
                url: '/auth/revoke-all',
                dataType: 'json',
                beforeSend: function (xhr) {
                    xhr.setRequestHeader('Authorization', 'Bearer ' + localStorage.getItem('token'));
                },
                success: function (data) {
                    showAlert('#profileAlert', (data.message || 'Đã thu hồi toàn bộ token.') + ' Hãy bấm "Kiểm tra GET /users/me" để xem phản hồi 401!', true);
                    $('#authStatusBadge')
                        .removeClass('badge-success')
                        .addClass('badge-danger')
                        .text('Đã thu hồi tất cả');
                    loadTokensTable();
                },
                error: function (xhr) {
                    showAlert('#profileAlert', extractErrorMessage(xhr, 'Không thể thu hồi tất cả token.'), false);
                }
            });
        });

        // Logout & revoke current tokens in DB
        $('#Logout').click(function () {
            const token = localStorage.getItem('token');
            const refreshToken = localStorage.getItem('refreshToken');
            $.ajax({
                type: 'POST',
                url: '/auth/logout',
                contentType: 'application/json; charset=utf-8',
                data: JSON.stringify({ refreshToken: refreshToken }),
                beforeSend: function (xhr) {
                    if (token) {
                        xhr.setRequestHeader('Authorization', 'Bearer ' + token);
                    }
                },
                complete: function () {
                    localStorage.clear();
                    window.location.href = '/login';
                }
            });
        });

        $('#copyAccessBtn').click(function () {
            navigator.clipboard.writeText(localStorage.getItem('token') || '').then(() => {
                showAlert('#profileAlert', 'Đã sao chép Access Token vào clipboard.', true);
            });
        });

        $('#copyRefreshBtn').click(function () {
            navigator.clipboard.writeText(localStorage.getItem('refreshToken') || '').then(() => {
                showAlert('#profileAlert', 'Đã sao chép Refresh Token vào clipboard.', true);
            });
        });
    }
});
