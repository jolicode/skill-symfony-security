<?php

namespace App\EventListener;

use Monolog\Attribute\WithMonologChannel;
use Psr\Cache\CacheItemPoolInterface;
use Psr\Log\LoggerInterface;
use Symfony\Component\DependencyInjection\Attribute\Target;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Component\RateLimiter\RateLimit;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;

/**
 * Global API rate limit, with escalation: clients that keep retrying after a 429 get banned for an hour.
 * Priority 20 runs it before the firewall (8), so unauthenticated requests are limited too.
 */
#[AsEventListener(event: KernelEvents::REQUEST, method: 'onRequest', priority: 20)]
#[AsEventListener(event: KernelEvents::RESPONSE, method: 'onResponse')]
#[WithMonologChannel('abuse')]
final readonly class ApiRateLimitListener
{
    private const BAN_DURATION = 3600;

    public function __construct(
        #[Target('api_global')] private RateLimiterFactoryInterface $apiGlobalLimiter,
        #[Target('api_penalty')] private RateLimiterFactoryInterface $apiPenaltyLimiter,
        #[Target('cache.rate_limiter')] private CacheItemPoolInterface $cacheRateLimiter,
        private LoggerInterface $logger,
    ) {
    }

    public function onRequest(RequestEvent $event): void
    {
        $request = $event->getRequest();
        if (!$event->isMainRequest() || !str_starts_with($request->getPathInfo(), '/api')) {
            return;
        }

        $key = $request->getClientIp() ?? 'unknown';

        $ban = $this->cacheRateLimiter->getItem('ban_'.hash('xxh128', $key));
        if ($ban->isHit()) { // banned clients don't even reach the limiter
            $event->setResponse($this->tooManyRequests($ban->get() - time()));

            return;
        }

        $limit = $this->apiGlobalLimiter->create($key)->consume();
        if ($limit->isAccepted()) {
            $request->attributes->set('_api_rate_limit', $limit);

            return;
        }

        if (!$this->apiPenaltyLimiter->create($key)->consume()->isAccepted()) { // refused, and still retrying
            $this->cacheRateLimiter->save($ban->set(time() + self::BAN_DURATION)->expiresAfter(self::BAN_DURATION));
            $this->logger->warning('Client temporarily banned after repeated rate limit violations');
            $event->setResponse($this->tooManyRequests(self::BAN_DURATION));

            return;
        }

        $this->logger->notice('API rate limit exceeded');
        $event->setResponse($this->tooManyRequests($limit->getRetryAfter()->getTimestamp() - time(), $limit));
    }

    public function onResponse(ResponseEvent $event): void
    {
        $limit = $event->getRequest()->attributes->get('_api_rate_limit');
        if ($limit instanceof RateLimit) {
            $event->getResponse()->headers->add([
                'X-RateLimit-Limit' => $limit->getLimit(),
                'X-RateLimit-Remaining' => $limit->getRemainingTokens(),
            ]);
        }
    }

    private function tooManyRequests(int $retryAfter, ?RateLimit $limit = null): JsonResponse
    {
        return new JsonResponse(['error' => 'too_many_requests'], 429, array_filter([
            'Retry-After' => max(1, $retryAfter),
            'X-RateLimit-Limit' => $limit?->getLimit(),
            'X-RateLimit-Remaining' => $limit?->getRemainingTokens(),
        ], static fn ($value) => null !== $value));
    }
}
