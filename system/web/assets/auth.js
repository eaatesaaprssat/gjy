document.querySelectorAll('input,select').forEach(function(input){
  if(!input.id) input.id='auth-'+input.name;
  var label=input.closest('.mb-3,.mb-4')?.querySelector('label');
  if(label) label.htmlFor=input.id;
  if(input.type!=='password') return;
  if(input.hasAttribute('data-password-mask')) return;
  var field=document.createElement('div'); field.className='password-field';
  input.parentNode.insertBefore(field,input); field.appendChild(input);
  var button=document.createElement('button'); button.type='button';button.className='password-toggle';button.textContent='显示';button.setAttribute('aria-label','显示密码');button.setAttribute('aria-pressed','false');
  button.onclick=function(){var show=input.type==='password';input.type=show?'text':'password';button.textContent=show?'隐藏':'显示';button.setAttribute('aria-label',show?'隐藏密码':'显示密码');button.setAttribute('aria-pressed',String(show));};field.appendChild(button);
});

document.querySelectorAll('[data-password-policy]').forEach(function(input) {
  const validate = function() {
    const value = input.value;
    const special = Array.from(value).some(character => {
      const code = character.charCodeAt(0);
      return code >= 33 && code <= 126 && !/[A-Za-z0-9]/.test(character);
    });
    const business = input.dataset.passwordPolicy === 'business';
    const valid = business ? value.length > 8 && value.length <= 128
      : value.length >= 10 && value.length <= 128 && /[A-Z]/.test(value) && /[a-z]/.test(value) && /[0-9]/.test(value) && special;
    input.setCustomValidity(valid ? '' : business ? '密码长度须大于 8 位，最多 128 位' : '密码须为 10 至 128 位，包含英文大写、小写字母、数字和特殊符号');
    const feedback = document.getElementById('passwordPolicyFeedback');
    if (feedback && input.id === 'newPassword') {
      const entered = value.length > 0;
      feedback.textContent = !entered ? '' : valid ? '密码符合要求' : '密码不符合要求';
      feedback.classList.toggle('password-match', entered && valid);
      feedback.classList.toggle('password-mismatch', entered && !valid);
      input.setAttribute('aria-invalid', String(entered && !valid));
    }
  };
  input.addEventListener('input', validate);
  input.addEventListener('change', validate);
  validate();
});
const newPassword = document.getElementById('newPassword');
const confirmPassword = document.getElementById('confirmPassword');
if (newPassword && confirmPassword) {
  const currentPassword = document.getElementById('currentPassword');
  const feedback = document.getElementById('passwordMatchFeedback');
  const button = document.getElementById('changePasswordButton');
  const form = document.getElementById('passwordForm');
  const check = function() {
    const entered = confirmPassword.value.length > 0;
    const matches = newPassword.value.length > 0 && newPassword.value === confirmPassword.value;
    confirmPassword.setCustomValidity(entered && !matches ? '两次输入的新密码不一致' : '');
    confirmPassword.setAttribute('aria-invalid', String(entered && !matches));
    if (feedback) {
      feedback.textContent = !entered ? '' : matches ? '两次输入的密码一致' : '两次输入的密码不一致';
      feedback.classList.toggle('password-mismatch', entered && !matches);
      feedback.classList.toggle('password-match', entered && matches);
    }
    if (button) button.disabled = form.dataset.submitting === 'true' || !matches || !newPassword.validity.valid || !confirmPassword.validity.valid || !currentPassword.validity.valid;
  };
  [currentPassword, newPassword, confirmPassword].forEach(input => {
    input.addEventListener('input', check);
    input.addEventListener('change', check);
  });
  window.addEventListener('pageshow', check);
  check();
  form.addEventListener('submit', async function(event) {
    event.preventDefault();
    if (button.disabled || !form.reportValidity()) return;
    form.dataset.submitting = 'true';
    check();
    try {
      const response = await fetch(form.action + '/api', {
        method: 'POST', body: new URLSearchParams(new FormData(form)), headers: {Accept: 'application/json'}
      });
      if (response.redirected) { window.location.assign(form.dataset.loginUrl); return; }
      if (!response.ok) throw new Error('请求未成功，请刷新页面后重试');
      const result = await response.json();
      await showActionConfirmation({
        title: result.success ? '密码修改成功' : '修改失败', message: result.msg,
        confirmLabel: result.success ? '重新登录' : '确定', notice: true, danger: !result.success
      });
      if (result.success) window.location.assign(form.dataset.loginUrl);
    } catch (error) {
      await showActionConfirmation({title: '提交提示', message: '提交未得到确认，请重新登录后核对密码修改结果。', notice: true, danger: true});
    } finally {
      form.dataset.submitting = 'false';
      check();
    }
  });
}
