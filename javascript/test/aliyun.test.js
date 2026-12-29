'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { createHash, createHmac } = require('node:crypto');
const { selectProvider } = require('../src/functions/providers');
const provider = selectProvider('aliyun');
const request = {
    channel: 'sms', endpoint: 'https://dysmsapi.aliyuncs.com/',
    credential: { identity: 'offlineId', secret: 'offlineSecret' },
    env: { ALIYUN_SIGN_NAME: '测试签名', ALIYUN_TEMPLATE_CODE: 'SMS_123456' },
    delivery: { phoneNumber: '+8613800000000', otp: '012345' },
};
test('build a signed form, preserve code and sign name, never put them in the URL', () => {
    const { method, url, headers, body } = provider.createRequest(request);
    assert.equal(url, request.endpoint);
    assert.equal(headers.host, 'dysmsapi.aliyuncs.com');
    assert.equal(method, 'POST');
    const form = new URLSearchParams(body);
    assert.deepEqual(JSON.parse(form.get('TemplateParam')), { code: '012345' });
    assert.equal(form.get('PhoneNumbers'), request.delivery.phoneNumber);
    assert.equal(form.get('SignName'), request.env.ALIYUN_SIGN_NAME);
    assert.equal(headers['x-acs-action'], 'SendSms');
    assert.equal(headers['x-acs-version'], '2017-05-25');
    assert.equal(form.has('Message'), false);
    assert.equal(form.has('From'), false);
    assert.equal(form.has('RegionId'), false);
    verifySignature(headers, body);
});
function verifySignature(headers, body) {
    const hash = s => createHash('sha256').update(s).digest('hex');
    const fields = ['content-type','host','x-acs-action','x-acs-content-sha256','x-acs-date','x-acs-signature-nonce','x-acs-version'];
    const head = fields.map(k => k + ':' + headers[k]).join('\n');
    const canonical = 'POST\n/\n\n' + head + '\n\n' + fields.join(';') + '\n' + hash(body);
    const signature = createHmac('sha256', request.credential.secret).update('ACS3-HMAC-SHA256\n' + hash(canonical)).digest('hex');
    assert.equal(headers.authorization, 'ACS3-HMAC-SHA256 Credential=offlineId,SignedHeaders=' + fields.join(';') + ',Signature=' + signature);
}
test('Hong Kong signs the registered Sender ID and preserves the OTP including leading zeros', () => {
    for (const first of '456789') {
        const phoneNumber = '+852' + first + '1234567';
        const { method, url, headers, body } = provider.createRequest({
            ...request, delivery: { ...request.delivery, phoneNumber, from: 'ignored', message: 'ignored' },
        });
        assert.equal(method, 'POST');
        assert.equal(url, 'https://dysmsapi.ap-southeast-1.aliyuncs.com/');
        assert.equal(headers.host, new URL(url).host);
        assert.equal(headers['x-acs-action'], 'SendMessageToGlobe');
        assert.equal(headers['x-acs-version'], '2018-05-01');
        const params = new URLSearchParams(body);
        assert.equal(params.size, 5);
        assert.deepEqual(Object.fromEntries(params), {
            RegionId: 'ap-southeast-1', To: phoneNumber.slice(1), From: 'COMTECH', Type: 'OTP',
            Message: 'Your COMTECH verification code is 012345. Do not share this code with anyone.',
        });
        verifySignature(headers, body);
    }
});
test('Hong Kong rejects malformed, multiple or out-of-scope numbers', () => {
    for (const phoneNumber of ['+85221234567', '+85231234567', '+8526123456', '+852612345678',
        '85261234567', '+852 61234567', '+85261234567,+85291234567', '+85261234567&From=OTHER']) {
        assert.throws(() => provider.createRequest({
            ...request, delivery: { ...request.delivery, phoneNumber },
        }), /Unsupported destination/);
    }
});
test('Macau and Mexico send one OTP via SendMessageToGlobe without a custom Sender ID', () => {
    for (const phoneNumber of ['+85361234567', '+525512345678']) {
        const { method, url, headers, body } = provider.createRequest({
            ...request, delivery: { ...request.delivery, phoneNumber, message: 'untrusted' },
        });
        assert.equal(method, 'POST');
        assert.equal(url, 'https://dysmsapi.ap-southeast-1.aliyuncs.com/');
        assert.equal(headers.host, new URL(url).host);
        assert.equal(headers['x-acs-action'], 'SendMessageToGlobe');
        assert.equal(headers['x-acs-version'], '2018-05-01');
        const params = new URLSearchParams(body);
        assert.equal(params.size, 4);
        assert.deepEqual(Object.fromEntries(params), {
            RegionId: 'ap-southeast-1', To: phoneNumber.slice(1), Type: 'OTP',
            Message: 'Your COMTECH verification code is 012345. Do not share this code with anyone.',
        });
        verifySignature(headers, body);
    }
});
test('international routing never uses a caller-supplied host and does not accept InvalidRegion', () => {
    assert.throws(() => provider.createRequest({
        ...request, endpoint: 'https://example.com/', delivery: { ...request.delivery, phoneNumber: '+85361234567' },
    }), /Unsupported channel or endpoint/);
    const rejected = provider.interpretResponse({
        ok: false, validJson: true, providerHttpStatus: 400, json: { Code: 'InvalidRegion' },
    });
    assert.equal(rejected.outcome, 'Fail');
    assert.equal(rejected.providerStatusName, 'InvalidRegion');
    assert.equal(rejected.failureReason, 'provider_http_error');
    assert.equal(rejected.providerMessageId, null);
});
test('reject other regions, malformed destinations, multiple numbers and invalid international OTPs', () => {
    for (const phoneNumber of ['+6591234567', '+85321234567', '+8536123456',
        '+853612345678', '+5215512345678', '+52551234567', '+525512345678,+85361234567',
        '+525512345678 ', ['+85361234567']]) {
        assert.throws(() => provider.createRequest({
            ...request, delivery: { ...request.delivery, phoneNumber },
        }), /Unsupported destination/);
    }
    for (const otp of ['123', '1234567', '12 345', 123456, null]) {
        assert.throws(() => provider.createRequest({
            ...request, delivery: { phoneNumber: '+85361234567', otp },
        }), /unsupported template code/);
    }
});
test('international acceptance requires successful HTTP, valid JSON and unambiguous ResponseCode', () => {
    const parse = (json, extra) => provider.interpretResponse({
        ok: true, validJson: true, providerHttpStatus: 200, json, ...extra,
    });
    const good = { ResponseCode: 'OK', MessageId: 'sms-00001' };
    assert.equal(parse(good).providerMessageId, good.MessageId);
    assert.equal(parse(good).outcome, 'Continue');
    assert.equal(parse({ ResponseCode: 'OK' }).outcome, 'Continue');
    assert.equal(parse({ ...good, MessageId: '<unsafe>' }).providerMessageId, null);
    assert.equal(parse(good, { validJson: false }).httpStatus, 502);
    assert.equal(parse(good, { ok: false, providerHttpStatus: 403 }).httpStatus, 400);
    for (const json of [{ MessageId: 'sms-00001' }, { ...good, Code: 'error' },
        { ResponseCode: 'FAILED', Code: 'OK' }, { ResponseCode: null, Code: 'OK' }, null]) {
        assert.equal(parse(json).httpStatus, 502);
        assert.equal(parse(json).providerMessageId, null);
    }
});
test('reject voice, missing OTP, numeric codes, unapproved destinations and changed origin', () => {
    for (const change of [{ channel: 'voice' }, { endpoint: 'https://example.com/' },
        { delivery: { ...request.delivery, otp: null } }, { delivery: { ...request.delivery, otp: 123456 } },
        { delivery: { ...request.delivery, phoneNumber: '+85200000000' } }]) {
        assert.throws(() => provider.createRequest({ ...request, ...change }));
    }
});
test('map provider acceptance, invalid results, rate limiting and policy blocks', () => {
    function status(Code, BizId, http = 200, validJson = true) {
        return provider.interpretResponse({ providerHttpStatus: http, ok: http >= 200 && http < 300, validJson, json: {Code, BizId} }).httpStatus;
    }
    assert.equal(status('OK', '123456'), 200);
    assert.equal(status('OK', '123456', 200, false), 502);
    assert.equal(status('OK', '123456', 400), 400);
    assert.equal(status('isv.BUSINESS_LIMIT_CONTROL'), 429);
    assert.equal(status('isv.BLACK_KEY_CONTROL_LIMIT'), 422);
    assert.equal(status('isv.SMS_TEMPLATE_ILLEGAL'), 502);
    assert.equal(status('unknown'), 502);
    assert.equal(status(undefined, undefined, 200, false), 502);
});

test('SendSms OK is acceptance even when the receipt cannot be stored', () => {
    for (const BizId of [undefined, null, '', 123, 'a'.repeat(129), 'bad\nreceipt', '<unsafe>']) {
        const result = provider.interpretResponse({
            ok: true, validJson: true, providerHttpStatus: 200, json: { Code: 'OK', BizId },
        });
        assert.equal(result.httpStatus, 200);
        assert.equal(result.outcome, 'Continue');
        assert.equal(result.failureReason, null);
        assert.equal(result.providerStatusName, 'OK');
        assert.equal(result.providerMessageId, null);
    }
});

test('preserve safe receipt IDs including caret, but never infer acceptance from a receipt alone', () => {
    for (const BizId of ['123456', '900000000000000000^0']) {
        const response = { ok: true, validJson: true, providerHttpStatus: 200, json: { Code: 'OK', BizId } };
        const result = provider.interpretResponse(response);
        assert.equal(result.httpStatus, 200);
        assert.equal(result.providerMessageId, BizId);
        for (const Code of [undefined, 'ok', 'UNKNOWN', 'isv.SMS_SIGNATURE_ILLEGAL']) {
            const failure = provider.interpretResponse({ ...response, json: { Code, BizId } });
            assert.equal(failure.httpStatus, 502);
            assert.equal(failure.providerMessageId, null);
        }
    }
});
