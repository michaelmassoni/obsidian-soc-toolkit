import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
    DetectOptions, IOCTransform, TransformOptions, applyEdits, defangIOC, findIOCs, iocTransformEdits,
    isLookupAllowed, isReservedIP, isValidIPv6, refangText
} from '../src/ioc';

const ALL: DetectOptions = { types: { ip: true, domain: true, url: true }, wholeNote: false };
const WHOLE_NOTE: DetectOptions = { ...ALL, wholeNote: true };

/**
 * The IOCs found in text, as "type:raw" strings
 */
function found(text: string, options: DetectOptions = ALL): string[] {
    return findIOCs(text, options).map(ioc => `${ioc.type}:${ioc.raw}`);
}

function transform(text: string, kind: IOCTransform, method: TransformOptions['defangingMethod'] = 'all-dots', wholeNote = false): string {
    return applyEdits(text, iocTransformEdits(text, kind, { ...ALL, wholeNote, defangingMethod: method }));
}

test('finds plain and defanged IPv4 addresses', () => {
    assert.deepEqual(found('8.8.8.8 and 1[.]2[.]3[.]4 and 1.2.3[.]4'), ['ip:8.8.8.8', 'ip:1[.]2[.]3[.]4', 'ip:1.2.3[.]4']);
    assert.deepEqual(found('999.1.1.1'), []);
});

test('finds IPv6 addresses and reports where they are', () => {
    const [ioc] = findIOCs('host 2001:4860:4860::8888 is up', ALL);
    assert.equal(ioc.raw, '2001:4860:4860::8888');
    assert.equal(ioc.start, 5);
    assert.equal(ioc.end, 25);
    assert.equal(ioc.value, '2001:4860:4860::8888');
});

test('finds IPv6 at the start and end of the text, and defanged', () => {
    assert.deepEqual(found('2001:db8::1'), ['ip:2001:db8::1']);
    assert.deepEqual(found('::1'), ['ip:::1']);
    assert.deepEqual(found('2001[:]db8[:]85a3::8a2e[:]370[:]7334'), ['ip:2001[:]db8[:]85a3::8a2e[:]370[:]7334']);
    assert.equal(findIOCs('2001[:]DB8::1', ALL)[0].value, '2001:db8::1');
});

test('finds IPv6 with an embedded IPv4 address or a zone', () => {
    assert.deepEqual(found('::ffff:1.2.3.4'), ['ip:::ffff:1.2.3.4']);
    assert.deepEqual(found('fe80::1%eth0 up'), ['ip:fe80::1%eth0']);
});

test('ignores IPv6 lookalikes and IPv6 glued to other text', () => {
    assert.deepEqual(found('at 12:30:45 today'), []);
    assert.deepEqual(found('x2001:db8::1'), []);
    assert.deepEqual(found('a.2001:db8::1'), []);
    assert.deepEqual(found(':2001:db8::1'), []);
    assert.deepEqual(found('[2001:db8::1'), []);
    assert.deepEqual(found(']2001:db8::1'), []);
    assert.deepEqual(found('2001:db8::1x'), []);
});

test('finds IPv6 after punctuation and whitespace', () => {
    assert.deepEqual(found('(2001:db8::1)'), ['ip:2001:db8::1']);
    assert.deepEqual(found('ips: 2001:db8::1, 2001:db8::2'), ['ip:2001:db8::1', 'ip:2001:db8::2']);
    assert.deepEqual(found('"2001:db8::1"'), ['ip:2001:db8::1']);
});

test('finds plain and defanged domains', () => {
    assert.deepEqual(found('evil.com and sub[.]evil[.]net and bad(.)org'), ['domain:evil.com', 'domain:sub[.]evil[.]net', 'domain:bad(.)org']);
    assert.equal(findIOCs('Evil.COM', ALL)[0].value, 'evil.com');
    assert.deepEqual(found('not-a-tld.notarealtld'), []);
});

test('finds domains at the start of the text and after punctuation', () => {
    assert.deepEqual(found('evil.com'), ['domain:evil.com']);
    assert.deepEqual(found('(evil.com)'), ['domain:evil.com']);
    assert.deepEqual(found('user@evil.com'), ['domain:evil.com']);
    assert.deepEqual(found('"evil.com", evil.net'), ['domain:evil.com', 'domain:evil.net']);
});

test('ignores domains glued to other text', () => {
    assert.deepEqual(found('path/evil.com'), []);
    assert.deepEqual(found('back\\evil.com'), []);
    assert.deepEqual(found('-evil.com'), []);
    assert.deepEqual(found('_evil.com'), []);
    assert.deepEqual(found('.evil.com'), []);
    assert.deepEqual(found(']evil.com'), []);
    assert.deepEqual(found(')evil.com'), []);
    assert.deepEqual(found('evil.com-x'), []);
});

test('ignores filename-like domains in whole notes unless defanged', () => {
    assert.deepEqual(found('see notes.md and run.sh', WHOLE_NOTE), []);
    assert.deepEqual(found('see notes.md', ALL), ['domain:notes.md']);
    assert.deepEqual(found('evil[.]zip', WHOLE_NOTE), ['domain:evil[.]zip']);
});

test('URLs take priority over the hosts inside them', () => {
    assert.deepEqual(found('go to https://evil.com/login.'), ['url:https://evil.com/login']);
    assert.deepEqual(found('hxxps[://]evil[.]com/a'), ['url:hxxps[://]evil[.]com/a']);
});

test('whole-note scans skip link targets, wikilinks and frontmatter', () => {
    const note = '---\nsource: evil.com\n---\n[report](https://evil.net/x) [[evil.org]] <https://evil.io> bad.com';
    assert.deepEqual(found(note, WHOLE_NOTE), ['domain:bad.com']);
});

test('defangs IOCs with either method', () => {
    assert.equal(transform('8.8.8.8 evil.com https://sub.evil.com/a.b', 'defang'), '8[.]8[.]8[.]8 evil[.]com hxxps://sub[.]evil[.]com/a.b');
    assert.equal(transform('8.8.8.8 sub.evil.com', 'defang', 'last-dot'), '8.8.8[.]8 sub.evil[.]com');
});

test('defangs IPv6 single colons but not double colons', () => {
    assert.equal(defangIOC('ip', '2001:db8::1', 'all-dots'), '2001[:]db8::1');
    assert.equal(defangIOC('ip', '2001:db8:0:0:0:0:0:1', 'all-dots'), '2001[:]db8[:]0[:]0[:]0[:]0[:]0[:]1');
    assert.equal(defangIOC('ip', '::ffff:1.2.3.4', 'all-dots'), '::ffff[:]1[.]2[.]3[.]4');
    assert.equal(defangIOC('ip', '::ffff:1.2.3.4', 'last-dot'), '::ffff[:]1.2.3[.]4');
    assert.equal(defangIOC('ip', '::1', 'all-dots'), '::1');
    assert.equal(transform('2001:db8::1', 'defang'), '2001[:]db8::1');
});

test('leaves partly defanged IOCs alone when defanging, and refangs them', () => {
    assert.equal(transform('1.2.3[.]4', 'defang'), '1.2.3[.]4');
    assert.equal(transform('1.2.3[.]4 hxxps[://]evil[.]com/x 2001[:]db8::1', 'refang'), '1.2.3.4 https://evil.com/x 2001:db8::1');
    assert.equal(refangText('fxp[:]//evil(.)com'), 'ftp://evil.com');
});

test('defang and refang round-trip', () => {
    const text = 'Seen 8.8.8.8, 2001:4860:4860::8888, evil.com and https://sub.evil.com/path?q=1 today.';
    const defanged = transform(text, 'defang');
    assert.notEqual(defanged, text);
    assert.equal(transform(defanged, 'refang'), text);
});

test('validates IPv6 and recognises reserved addresses', () => {
    assert.equal(isValidIPv6('2001:db8::1'), true);
    assert.equal(isValidIPv6('1::2::3'), false);
    assert.equal(isReservedIP('10.1.2.3'), true);
    assert.equal(isReservedIP('8.8.8.8'), false);
    assert.equal(isReservedIP('fe80::1'), true);
    assert.equal(isReservedIP('::ffff:8.8.8.8'), false);
    assert.equal(isReservedIP('::ffff:192.168.1.1'), true);
});

test('only allows lookups of public IOCs outside the never-look-up list', () => {
    assert.equal(isLookupAllowed({ type: 'ip', value: '8.8.8.8' }, []), true);
    assert.equal(isLookupAllowed({ type: 'ip', value: '192.168.0.1' }, []), false);
    assert.equal(isLookupAllowed({ type: 'domain', value: 'www.example.com' }, []), false);
    assert.equal(isLookupAllowed({ type: 'domain', value: 'mail.corp.com' }, ['corp.com']), false);
    assert.equal(isLookupAllowed({ type: 'url', value: 'https://corp.com/x' }, ['corp.com']), false);
    assert.equal(isLookupAllowed({ type: 'url', value: 'https://evil.com/x' }, ['corp.com']), true);
});
