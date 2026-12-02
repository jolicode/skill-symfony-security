<?php

namespace App\Security;

use App\Repository\ApiClientRepository;
use Monolog\Attribute\WithMonologChannel;
use Psr\Cache\CacheItemPoolInterface;
use Psr\Clock\ClockInterface;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Core\Exception\CustomUserMessageAuthenticationException;
use Symfony\Component\Security\Http\Authenticator\AbstractAuthenticator;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Passport;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;

/**
 * Signed string: METHOD \n PATH \n CANONICAL_QUERY \n TIMESTAMP \n NONCE \n SHA256(BODY).
 * The nonce cache must be shared between servers (Redis). For strict guarantees under concurrency,
 * use an atomic "SET NX" instead of the read-then-write below.
 */
#[WithMonologChannel('abuse')]
final class HmacAuthenticator extends AbstractAuthenticator
{
    private const MAX_CLOCK_SKEW = 300; // seconds

    public function __construct(
        private readonly ApiClientRepository $clients,
        private readonly CacheItemPoolInterface $cacheApp,
        private readonly ClockInterface $clock,
        private readonly LoggerInterface $logger,
    ) {
    }

    public function supports(Request $request): ?bool
    {
        return $request->headers->has('X-Api-Key');
    }

    public function authenticate(Request $request): Passport
    {
        $apiKey = (string) $request->headers->get('X-Api-Key');
        $timestamp = (string) $request->headers->get('X-Timestamp');
        $nonce = (string) $request->headers->get('X-Nonce');
        $signature = (string) $request->headers->get('X-Signature');

        if (!ctype_digit($timestamp) || abs($this->clock->now()->getTimestamp() - (int) $timestamp) > self::MAX_CLOCK_SKEW) {
            throw new CustomUserMessageAuthenticationException('Expired or invalid timestamp.'); // freshness
        }
        if (!preg_match('/^[A-Za-z0-9_-]{16,64}$/', $nonce)) {
            throw new CustomUserMessageAuthenticationException('Invalid nonce.');
        }

        $client = $this->clients->findOneByApiKey($apiKey)
            ?? throw new CustomUserMessageAuthenticationException('Invalid signature.');

        $stringToSign = implode("\n", [
            $request->getMethod(),
            $request->getPathInfo(),
            $request->getQueryString() ?? '', // already normalised by Symfony (sorted, encoded)
            $timestamp,
            $nonce,
            hash('sha256', $request->getContent()),
        ]);
        $expected = base64_encode(hash_hmac('sha256', $stringToSign, $client->getSecret(), true));

        if (!hash_equals($expected, $signature)) { // never ===: constant-time comparison
            throw new CustomUserMessageAuthenticationException('Invalid signature.');
        }

        $item = $this->cacheApp->getItem('hmac_nonce_'.hash('xxh128', $apiKey.$nonce));
        if ($item->isHit()) { // replay: a nonce can only be used once
            throw new CustomUserMessageAuthenticationException('Replayed request.');
        }
        $this->cacheApp->save($item->set(true)->expiresAfter(2 * self::MAX_CLOCK_SKEW));

        return new SelfValidatingPassport(new UserBadge($client->getUserIdentifier(), static fn () => $client));
    }

    public function onAuthenticationSuccess(Request $request, TokenInterface $token, string $firewallName): ?Response
    {
        return null; // let the request continue
    }

    public function onAuthenticationFailure(Request $request, AuthenticationException $exception): ?Response
    {
        $this->logger->warning('HMAC authentication failed', ['reason' => $exception->getMessageKey()]); // detail in logs only

        return new JsonResponse(['error' => 'unauthorized'], Response::HTTP_UNAUTHORIZED); // generic for the client
    }
}
