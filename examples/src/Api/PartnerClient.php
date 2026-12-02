<?php

namespace App\Api;

use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Contracts\HttpClient\HttpClientInterface;
use Symfony\Contracts\HttpClient\ResponseInterface;

/** Client side of the HMAC scheme: signs each request before sending it. */
final readonly class PartnerClient
{
    public function __construct(
        private HttpClientInterface $httpClient,
        #[Autowire('%env(PARTNER_API_KEY)%')] private string $apiKey,
        #[Autowire('%env(PARTNER_HMAC_SECRET)%')] #[\SensitiveParameter] private string $secret,
    ) {
    }

    public function createOrder(array $payload): ResponseInterface
    {
        $body = json_encode($payload, \JSON_THROW_ON_ERROR);
        $timestamp = (string) time();
        $nonce = bin2hex(random_bytes(16));

        $stringToSign = implode("\n", ['POST', '/api/partner/orders', '', $timestamp, $nonce, hash('sha256', $body)]);
        $signature = base64_encode(hash_hmac('sha256', $stringToSign, $this->secret, true));

        return $this->httpClient->request('POST', 'https://api.example.com/api/partner/orders', [
            'headers' => [
                'Content-Type' => 'application/json',
                'X-Api-Key' => $this->apiKey,
                'X-Timestamp' => $timestamp,
                'X-Nonce' => $nonce,
                'X-Signature' => $signature,
            ],
            'body' => $body,
        ]);
    }
}
