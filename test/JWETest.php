<?php

namespace test;

use JOSE_JWE;
use JOSE_JWT;

use phpseclib\Crypt\AES;
use phpseclib\Crypt\Random;
use phpseclib\Crypt\RSA;

class JWETest extends JOSETestCase
{
    var $plain_text;
    var $rsa_keys;

    function setUp(): void
    {
        parent::setUp();
        $this->plain_text = 'Hello World';
    }

    function testToString()
    {
        $jwe = new JOSE_JWE($this->plain_text);
        $jwe->encrypt($this->rsa_keys['public']);
        $segments = explode('.', $jwe->toString());
        $this->assertEquals(5, count($segments));
    }

    function test__toString()
    {
        $jwe = new JOSE_JWE($this->plain_text);
        $jwe->encrypt($this->rsa_keys['public']);
        $segments = explode('.', sprintf('%s', $jwe));
        $this->assertEquals(5, count($segments));
    }

    function testEncryptRSA15_A128CBCHS256()
    {
        $jwe = new JOSE_JWE($this->plain_text);
        $jwe->encrypt($this->rsa_keys['public']);
        $jwe_decoded = JOSE_JWT::decode($jwe->toString());
        $this->assertEquals($this->plain_text, $jwe_decoded->decrypt($this->rsa_keys['private'])->plain_text);
    }

    function testEncryptRSA15_A256CBCHS512()
    {
        $jwe = new JOSE_JWE($this->plain_text);
        $jwe->encrypt($this->rsa_keys['public'], 'RSA1_5', 'A256CBC-HS512');
        $jwe_decoded = JOSE_JWT::decode($jwe->toString());
        $this->assertEquals($this->plain_text, $jwe_decoded->decrypt($this->rsa_keys['private'])->plain_text);
    }

    function testEncryptRSA15_A128GCM()
    {
        $jwe = new JOSE_JWE($this->plain_text);
        $this->expectException('JOSE_Exception_UnexpectedAlgorithm');
        $jwe->encrypt($this->rsa_keys['public'], 'RSA1_5', 'A128GCM');
    }

    function testEncryptRSA15_A256GCM()
    {
        $jwe = new JOSE_JWE($this->plain_text);
        $this->expectException('JOSE_Exception_UnexpectedAlgorithm');
        $jwe->encrypt($this->rsa_keys['public'], 'RSA1_5', 'A256GCM');
    }

    function testEncryptRSAOAEP_A128CBCHS256()
    {
        $jwe = new JOSE_JWE($this->plain_text);
        $jwe->encrypt($this->rsa_keys['public'], 'RSA-OAEP');
        $jwe_decoded = JOSE_JWT::decode($jwe->toString());
        $this->assertEquals($this->plain_text, $jwe_decoded->decrypt($this->rsa_keys['private'])->plain_text);
    }

    function testEncryptRSAOAEP_A256CBCHS512()
    {
        $jwe = new JOSE_JWE($this->plain_text);
        $jwe->encrypt($this->rsa_keys['public'], 'RSA-OAEP', 'A256CBC-HS512');
        $jwe_decoded = JOSE_JWT::decode($jwe->toString());
        $this->assertEquals($this->plain_text, $jwe_decoded->decrypt($this->rsa_keys['private'])->plain_text);
    }

    function testEncryptDir_A128CBCHS256()
    {
        $secret = Random::string(256 / 8);
        $jwe = new JOSE_JWE($this->plain_text);
        $jwe = $jwe->encrypt($secret, 'dir');
        $jwe_decoded = JOSE_JWT::decode($jwe->toString());
        $this->assertEquals($this->plain_text, $jwe_decoded->decrypt($secret)->plain_text);
    }

    function testEncryptA128KW_A128CBCHS256()
    {
        $jwe = new JOSE_JWE($this->plain_text);
        $this->expectException('JOSE_Exception_UnexpectedAlgorithm');
        $jwe->encrypt($this->rsa_keys['public'], 'A128KW');
    }

    function testEncryptRSA15_Unknown()
    {
        $jwe = new JOSE_JWE($this->plain_text);
        $this->expectException('JOSE_Exception_UnexpectedAlgorithm');
        $jwe->encrypt($this->rsa_keys['public'], 'RSA1_5', 'Unknown');
    }

    function testEncryptUnknown_A128CBCHS256()
    {
        $jwe = new JOSE_JWE($this->plain_text);
        $this->expectException('JOSE_Exception_UnexpectedAlgorithm');
        $jwe->encrypt($this->rsa_keys['public'], 'Unknown');
    }

    function testDecryptRSA15_A128CBCHS256()
    {
        $input = 'eyJhbGciOiJSU0ExXzUiLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0.A2_4qS-61x17Q9NdT5kE0Qv5vw-D7zqGxACw42qM6l1iIHu31cENA8O5GTUhWordW3f93WY4ap1ZvCHO7pbbCF4NpOIMKjZtHObHRtPnA12zn-JZIxPCUHDtIQ6ucT-B0g5AmKDEDFO78Murz5l9QZH_Tl5t5x5-Asi3BO9Mm4s5dldykMvFxdC1j5IZ1ZBgN243OdKmvkTa0dn9wgjz9XEZHXoX_TKE4kDMyzIgW_U6Y4mP-cfZjQhTZAGwsBEz1kYTbM0bCf-FK3BBktpWZzjp4Y7cL6Zc7CabkNWAmMPcenxOFQZCOTeikmj4xrgZ9uPJ-DwJJNlnW_jPhEaesw.E1-sid2lZsrNOqc9vjgajg.s9vv7y5Qt5MwpA2AEGeuBQ.gH1oQlBSCdMK_jJEtoyWAw';
        $jwe = JOSE_JWE::decode($input);
        $jwe->decrypt($this->rsa_keys['private']);
        $this->assertEquals($this->plain_text, $jwe->plain_text);
    }

    function testDecode()
    {
        $input = 'eyJhbGciOiJSU0ExXzUiLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0.A2_4qS-61x17Q9NdT5kE0Qv5vw-D7zqGxACw42qM6l1iIHu31cENA8O5GTUhWordW3f93WY4ap1ZvCHO7pbbCF4NpOIMKjZtHObHRtPnA12zn-JZIxPCUHDtIQ6ucT-B0g5AmKDEDFO78Murz5l9QZH_Tl5t5x5-Asi3BO9Mm4s5dldykMvFxdC1j5IZ1ZBgN243OdKmvkTa0dn9wgjz9XEZHXoX_TKE4kDMyzIgW_U6Y4mP-cfZjQhTZAGwsBEz1kYTbM0bCf-FK3BBktpWZzjp4Y7cL6Zc7CabkNWAmMPcenxOFQZCOTeikmj4xrgZ9uPJ-DwJJNlnW_jPhEaesw.E1-sid2lZsrNOqc9vjgajg.s9vv7y5Qt5MwpA2AEGeuBQ.gH1oQlBSCdMK_jJEtoyWAw';
        $jwe = JOSE_JWE::decode($input);
        $this->assertNull($jwe->plain_text);
        $this->assertEquals(array(
            "alg" => "RSA1_5",
            "enc" => "A128CBC-HS256"
        ), $jwe->header);
    }

    function testConstructFromJWT()
    {
        $jwt = new JOSE_JWT(array('foo' => 'bar'));
        $jwe = new JOSE_JWE($jwt);
        $jwe->encrypt($this->rsa_keys['public']);
        $jwe_decoded = JOSE_JWT::decode($jwe->toString());
        $decrypted = $jwe_decoded->decrypt($this->rsa_keys['private']);
        $this->assertEquals($jwt->toString(), $decrypted->plain_text);
    }

    function testConstructFromNull()
    {
        $jwe = new JOSE_JWE();
        $this->assertArrayNotHasKey('typ', $jwe->header);
    }

    function testEncryptDir_A256CBCHS512()
    {
        $secret = Random::string(512 / 8);
        $jwe = new JOSE_JWE($this->plain_text);
        $jwe = $jwe->encrypt($secret, 'dir', 'A256CBC-HS512');
        $jwe_decoded = JOSE_JWT::decode($jwe->toString());
        $this->assertEquals($this->plain_text, $jwe_decoded->decrypt($secret)->plain_text);
    }

    function testEncryptWithJWKSetsKid()
    {
        $rsa = new \phpseclib\Crypt\RSA();
        $rsa->loadKey($this->rsa_keys['public']);
        $jwk = \JOSE_JWK::encode($rsa, array('kid' => 'test-key-id'));
        $jwe = new JOSE_JWE($this->plain_text);
        $jwe->encrypt($jwk);
        $this->assertEquals('test-key-id', $jwe->header['kid']);
    }

    function testEncryptWithCryptRSA()
    {
        $rsa = new \phpseclib\Crypt\RSA();
        $rsa->loadKey($this->rsa_keys['public']);
        $jwe = new JOSE_JWE($this->plain_text);
        $jwe->encrypt($rsa);
        $segments = explode('.', $jwe->toString());
        $this->assertEquals(5, count($segments));
    }

    function testEncryptA256KW()
    {
        $jwe = new JOSE_JWE($this->plain_text);
        $this->expectException('JOSE_Exception_UnexpectedAlgorithm');
        $jwe->encrypt($this->rsa_keys['public'], 'A256KW');
    }

    function testEncryptECDHES()
    {
        $jwe = new JOSE_JWE($this->plain_text);
        $this->expectException('JOSE_Exception_UnexpectedAlgorithm');
        $jwe->encrypt($this->rsa_keys['public'], 'ECDH-ES');
    }

    function testEncryptECDHES_A128KW()
    {
        $jwe = new JOSE_JWE($this->plain_text);
        $this->expectException('JOSE_Exception_UnexpectedAlgorithm');
        $jwe->encrypt($this->rsa_keys['public'], 'ECDH-ES+A128KW');
    }

    function testEncryptECDHES_A256KW()
    {
        $jwe = new JOSE_JWE($this->plain_text);
        $this->expectException('JOSE_Exception_UnexpectedAlgorithm');
        $jwe->encrypt($this->rsa_keys['public'], 'ECDH-ES+A256KW');
    }

    function testDecryptRSAOAEP_A128CBCHS256()
    {
        $jwe = new JOSE_JWE($this->plain_text);
        $jwe->encrypt($this->rsa_keys['public'], 'RSA-OAEP');
        $jwe_decoded = JOSE_JWT::decode($jwe->toString());
        $decrypted = $jwe_decoded->decrypt($this->rsa_keys['private']);
        $this->assertEquals($this->plain_text, $decrypted->plain_text);
    }

    function testDecryptRSAOAEP_A256CBCHS512()
    {
        $jwe = new JOSE_JWE($this->plain_text);
        $jwe->encrypt($this->rsa_keys['public'], 'RSA-OAEP', 'A256CBC-HS512');
        $jwe_decoded = JOSE_JWT::decode($jwe->toString());
        $decrypted = $jwe_decoded->decrypt($this->rsa_keys['private']);
        $this->assertEquals($this->plain_text, $decrypted->plain_text);
    }

    function testDecryptRSA15_A256CBCHS512()
    {
        $jwe = new JOSE_JWE($this->plain_text);
        $jwe->encrypt($this->rsa_keys['public'], 'RSA1_5', 'A256CBC-HS512');
        $jwe_decoded = JOSE_JWT::decode($jwe->toString());
        $decrypted = $jwe_decoded->decrypt($this->rsa_keys['private']);
        $this->assertEquals($this->plain_text, $decrypted->plain_text);
    }

    function testDecryptWithCryptRSA()
    {
        $jwe = new JOSE_JWE($this->plain_text);
        $jwe->encrypt($this->rsa_keys['public']);
        $jwe_decoded = JOSE_JWT::decode($jwe->toString());
        $rsa = new \phpseclib\Crypt\RSA();
        $rsa->loadKey($this->rsa_keys['private']);
        $decrypted = $jwe_decoded->decrypt($rsa);
        $this->assertEquals($this->plain_text, $decrypted->plain_text);
    }

    function testDecryptDir_A128CBCHS256()
    {
        $secret = Random::string(256 / 8);
        $jwe = new JOSE_JWE($this->plain_text);
        $jwe = $jwe->encrypt($secret, 'dir');
        $jwe_decoded = JOSE_JWT::decode($jwe->toString());
        $decrypted = $jwe_decoded->decrypt($secret);
        $this->assertEquals($this->plain_text, $decrypted->plain_text);
    }

    function testDecryptDir_A256CBCHS512()
    {
        $secret = Random::string(512 / 8);
        $jwe = new JOSE_JWE($this->plain_text);
        $jwe = $jwe->encrypt($secret, 'dir', 'A256CBC-HS512');
        $jwe_decoded = JOSE_JWT::decode($jwe->toString());
        $decrypted = $jwe_decoded->decrypt($secret);
        $this->assertEquals($this->plain_text, $decrypted->plain_text);
    }

    function testDecryptA128KW()
    {
        $jwe = new JOSE_JWE($this->plain_text);
        $jwe->encrypt($this->rsa_keys['public']);
        $jwe_decoded = JOSE_JWT::decode($jwe->toString());
        // Manually override the header to simulate an A128KW token
        $jwe_decoded->header['alg'] = 'A128KW';
        $this->expectException('JOSE_Exception_UnexpectedAlgorithm');
        $jwe_decoded->decrypt($this->rsa_keys['private']);
    }

    function testDecryptUnknownAlgorithm()
    {
        $jwe = new JOSE_JWE($this->plain_text);
        $jwe->encrypt($this->rsa_keys['public']);
        $jwe_decoded = JOSE_JWT::decode($jwe->toString());
        $jwe_decoded->header['alg'] = 'Unknown';
        $this->expectException('JOSE_Exception_UnexpectedAlgorithm');
        $jwe_decoded->decrypt($this->rsa_keys['private']);
    }

    function testDecryptInvalidAuthenticationTag()
    {
        $jwe = new JOSE_JWE($this->plain_text);
        $jwe->encrypt($this->rsa_keys['public']);
        $jwe_decoded = JOSE_JWT::decode($jwe->toString());
        // Corrupt the authentication tag
        $jwe_decoded->authentication_tag = 'invalid';
        $this->expectException('JOSE_Exception_DecryptionFailed');
        $jwe_decoded->decrypt($this->rsa_keys['private']);
    }

    function testEncryptReturnsJWE()
    {
        $jwe = new JOSE_JWE($this->plain_text);
        $result = $jwe->encrypt($this->rsa_keys['public']);
        $this->assertInstanceOf('JOSE_JWE', $result);
    }

    function testDecryptReturnsJWE()
    {
        $jwe = new JOSE_JWE($this->plain_text);
        $jwe->encrypt($this->rsa_keys['public']);
        $jwe_decoded = JOSE_JWT::decode($jwe->toString());
        $result = $jwe_decoded->decrypt($this->rsa_keys['private']);
        $this->assertInstanceOf('JOSE_JWE', $result);
    }

    function testEncryptFromJWTEncryptMethod()
    {
        $jwt = new JOSE_JWT(array('foo' => 'bar'));
        $jwe = $jwt->encrypt($this->rsa_keys['public'], 'RSA-OAEP', 'A256CBC-HS512');
        $this->assertInstanceOf('JOSE_JWE', $jwe);
        $jwe_decoded = JOSE_JWT::decode($jwe->toString());
        $decrypted = $jwe_decoded->decrypt($this->rsa_keys['private']);
        $this->assertEquals($jwt->toString(), $decrypted->plain_text);
    }

    function testHeaderDoesNotContainTyp()
    {
        $jwe = new JOSE_JWE($this->plain_text);
        $this->assertArrayNotHasKey('typ', $jwe->header);
    }

    function testDirEncryptedKeyIsEmpty()
    {
        $secret = Random::string(256 / 8);
        $jwe = new JOSE_JWE($this->plain_text);
        $jwe = $jwe->encrypt($secret, 'dir');
        $this->assertEmpty($jwe->jwe_encrypted_key);
    }

    function testToStringHasFiveSegments()
    {
        $jwe = new JOSE_JWE($this->plain_text);
        $jwe->encrypt($this->rsa_keys['public']);
        $segments = explode('.', $jwe->toString());
        $this->assertEquals(5, count($segments));
        // Verify each segment is non-empty except possibly encrypted key
        $this->assertNotEmpty($segments[0]); // header
        $this->assertNotEmpty($segments[1]); // encrypted key
        $this->assertNotEmpty($segments[2]); // IV
        $this->assertNotEmpty($segments[3]); // cipher text
        $this->assertNotEmpty($segments[4]); // auth tag
    }

    function testDecodeHeaderValues()
    {
        $jwe = new JOSE_JWE($this->plain_text);
        $jwe->encrypt($this->rsa_keys['public'], 'RSA-OAEP', 'A256CBC-HS512');
        $jwe_decoded = JOSE_JWT::decode($jwe->toString());
        $this->assertEquals('RSA-OAEP', $jwe_decoded->header['alg']);
        $this->assertEquals('A256CBC-HS512', $jwe_decoded->header['enc']);
    }

    function testRoundTripLongPlainText()
    {
        $long_text = str_repeat('The quick brown fox jumps over the lazy dog. ', 100);
        $jwe = new JOSE_JWE($long_text);
        $jwe->encrypt($this->rsa_keys['public']);
        $jwe_decoded = JOSE_JWT::decode($jwe->toString());
        $decrypted = $jwe_decoded->decrypt($this->rsa_keys['private']);
        $this->assertEquals($long_text, $decrypted->plain_text);
    }

    /**
     * @dataProvider rsaKeyProvider
     */
    function testDecryptDirWithRSAKeyIsRefused($key)
    {
        $token = $this->buildToken('dir', (string) $key, '');
        $this->expectException('JOSE_Exception_UnexpectedAlgorithm');
        JOSE_JWT::decode($token)->decrypt($key);
    }

    /**
     * @dataProvider rsaKeyProvider
     */
    function testEncryptDirWithRSAKeyIsRefused($key)
    {
        $jwe = new JOSE_JWE($this->plain_text);
        $this->expectException('JOSE_Exception_UnexpectedAlgorithm');
        $jwe->encrypt($key, 'dir');
    }

    function rsaKeyProvider()
    {
        $pem = file_get_contents(__DIR__ . '/fixtures/private_key.pem');
        $rsa = new RSA();
        $rsa->loadKey($pem);
        $public = new RSA();
        $public->loadKey(file_get_contents(__DIR__ . '/fixtures/public_key.pem'));

        return array(
            'PKCS#1 PEM' => array($pem),
            'PKCS#8 PEM' => array($rsa->getPrivateKey(RSA::PRIVATE_FORMAT_PKCS8)),
            'base64 without PEM header' => array(preg_replace('/-----[^-]+-----|\s/', '', $pem)),
            'RSA instance' => array($rsa),
            'JWK' => array(\JOSE_JWK::encode($public))
        );
    }

    function testDecryptDirWithOtherPEMIsRefused()
    {
        $pem = "-----BEGIN EC PRIVATE KEY-----\n" . base64_encode(str_repeat('x', 90)) . "\n-----END EC PRIVATE KEY-----";
        $token = $this->buildToken('dir', $pem, '');
        $this->expectException('JOSE_Exception_UnexpectedAlgorithm');
        JOSE_JWT::decode($token)->decrypt($pem);
    }

    /**
     * @dataProvider brokenTokenProvider
     */
    function testBrokenTokensFailTheSameWay($algorithm, $breakage)
    {
        $token = $this->buildBrokenToken($algorithm, $breakage);
        $jwe = JOSE_JWT::decode($token);
        try {
            $jwe->decrypt($this->rsa_keys['private']);
            $this->fail('A broken token was decrypted');
        } catch (\JOSE_Exception $e) {
            $this->assertSame('JOSE_Exception_DecryptionFailed', get_class($e));
            $this->assertSame('Payload decryption failed', $e->getMessage());
            $this->assertNull($jwe->plain_text);
        }
    }

    function brokenTokenProvider()
    {
        $cases = array();
        foreach (array('RSA1_5', 'RSA-OAEP') as $algorithm) {
            foreach (array('rsa padding', 'encrypted key length', 'two rsa blocks', 'short key', 'long key', 'cipher text', 'tag') as $breakage) {
                $cases["$algorithm, $breakage"] = array($algorithm, $breakage);
            }
        }
        return $cases;
    }

    function testDecryptEncryptedKeyWithoutLeadingZeroByte()
    {
        $rsa = new RSA();
        $rsa->loadKey($this->rsa_keys['public']);
        $rsa->setEncryptionMode(RSA::ENCRYPTION_OAEP);
        $key = Random::string(256 / 8);
        do {
            $encrypted_key = $rsa->encrypt($key);
        } while ($encrypted_key[0] !== "\0");

        $jwe = JOSE_JWT::decode($this->buildToken('RSA-OAEP', $key, substr($encrypted_key, 1)));
        $this->assertSame('Hello World', $jwe->decrypt($this->rsa_keys['private'])->plain_text);
    }

    private function buildBrokenToken($algorithm, $breakage)
    {
        $rsa = new RSA();
        $rsa->loadKey($this->rsa_keys['public']);
        $rsa->setEncryptionMode($algorithm === 'RSA1_5' ? RSA::ENCRYPTION_PKCS1 : RSA::ENCRYPTION_OAEP);
        $lengths = array('short key' => 10, 'long key' => 40);
        $key = Random::string(isset($lengths[$breakage]) ? $lengths[$breakage] : 256 / 8);
        $encrypted_key = $rsa->encrypt($key);
        if ($breakage === 'rsa padding') {
            $encrypted_key = "\0" . Random::string(strlen($encrypted_key) - 1);
        } else if ($breakage === 'encrypted key length') {
            $encrypted_key = 'too short';
        } else if ($breakage === 'two rsa blocks') {
            $encrypted_key = $rsa->encrypt(substr($key, 0, 16)) . $rsa->encrypt(substr($key, 16));
        }
        $segments = explode('.', $this->buildToken($algorithm, $key, $encrypted_key));
        if ($breakage === 'cipher text') {
            $segments[3] = \JOSE_URLSafeBase64::encode(Random::string(16));
        } else if ($breakage === 'tag') {
            $segments[4] = \JOSE_URLSafeBase64::encode(Random::string(16));
        }
        return implode('.', $segments);
    }

    private function buildToken($algorithm, $key, $encrypted_key)
    {
        $header = \JOSE_URLSafeBase64::encode(json_encode(array('alg' => $algorithm, 'enc' => 'A128CBC-HS256')));
        $iv = Random::string(16);
        $aes = new AES(AES::MODE_CBC);
        $aes->setKey(str_pad(substr($key, 16), 16, "\0"));
        $aes->setIV($iv);
        $cipher_text = $aes->encrypt($this->plain_text ?: 'Hello World');
        $secured_input = $header . $iv . $cipher_text . pack('N2', 0, strlen($header) * 8);
        $tag = substr(hash_hmac('sha256', $secured_input, substr($key, 0, 16), true), 0, 16);

        return implode('.', array_merge(array($header), array_map(array('JOSE_URLSafeBase64', 'encode'), array(
            $encrypted_key, $iv, $cipher_text, $tag
        ))));
    }
}
