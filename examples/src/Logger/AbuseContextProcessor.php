<?php

namespace App\Logger;

use Monolog\Attribute\AsMonologProcessor;
use Monolog\LogRecord;
use Symfony\Component\HttpFoundation\RequestStack;

/** Adds request context to every record of the "abuse" channel. IPs are personal data: set a retention. */
#[AsMonologProcessor(channel: 'abuse')]
final readonly class AbuseContextProcessor
{
    public function __construct(private RequestStack $requestStack)
    {
    }

    public function __invoke(LogRecord $record): LogRecord
    {
        $request = $this->requestStack->getMainRequest();
        if (null === $request) {
            return $record;
        }

        return $record->with(extra: $record->extra + [
            'ip' => $request->getClientIp(),
            'method' => $request->getMethod(),
            'path' => $request->getPathInfo(),
            'route' => $request->attributes->get('_route'),
            'user_agent' => $request->headers->get('User-Agent'),
        ]);
    }
}
