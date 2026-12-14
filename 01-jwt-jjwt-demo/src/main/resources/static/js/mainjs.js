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
                    localStorage.setItem('token', data.token);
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
    // PROFILE PAGE
    // =========================================
    if (page === 'profile') {
        const token = localStorage.getItem('token');
        if (!token) {
            window.location.href = '/login';
            return;
        }

        function renderTokenPreview(jwt) {
            $('#rawTokenBox').text(jwt);
            const parts = jwt.split('.');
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
                contentType: 'application/json; charset=utf-8',
                beforeSend: function (xhr) {
                    xhr.setRequestHeader('Authorization', 'Bearer ' + localStorage.getItem('token'));
                },
                success: function (data) {
                    $('#profile').text(data.fullName);
                    $('#profileEmail').text(data.email);
                    $('#navUserEmail').text(data.email);
                    $('#profileId').text('#' + data.id);
                    $('#profileStatus').text(data.enabled ? 'Đang hoạt động' : 'Đã khóa');
                    $('#profileCreatedAt').text(formatDate(data.createdAt));
                    if (data.images) {
                        $('#images').attr('src', data.images);
                    }
                    if (notify) {
                        showAlert('#profileAlert', 'GET /users/me thành công (HTTP 200 OK) - JWT hợp lệ!', true);
                    }
                },
                error: function (xhr) {
                    const msg = extractErrorMessage(xhr, 'Phiên đăng nhập không hợp lệ hoặc đã hết hạn.');
                    showAlert('#profileAlert', 'Lỗi xác thực: ' + msg, false);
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
                    if (!users.length) {
                        $('#usersTableBody').html('<tr><td colspan="4" style="text-align:center;color:#6b7280;">Chưa có tài khoản nào.</td></tr>');
                        return;
                    }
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
                    $('#usersTableBody').html('<tr><td colspan="4" style="text-align:center;color:#b91c1c;">Không thể tải danh sách người dùng.</td></tr>');
                }
            });
        }

        renderTokenPreview(token);
        loadProfile(false);
        loadAllUsers();

        $('#testMeBtn').click(function () {
            loadProfile(true);
        });

        $('#reloadUsersBtn').click(function () {
            loadAllUsers();
        });

        $('#copyTokenBtn').click(function () {
            navigator.clipboard.writeText(localStorage.getItem('token') || '').then(() => {
                showAlert('#profileAlert', 'Đã sao chép JWT Access Token vào clipboard.', true);
            });
        });

        $('#Logout').click(function () {
            localStorage.clear();
            window.location.href = '/login';
        });
    }
});
