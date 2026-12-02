<?php

namespace App\EventListener;

use Monolog\Attribute\WithMonologChannel;
use Psr\Log\LoggerInterface;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\Security\Core\Exception\TooManyLoginAttemptsAuthenticationException;
use Symfony\Component\Security\Http\Event\LoginFailureEvent;

#[AsEventListener]
#[WithMonologChannel('abuse')]
final readonly class LoginThrottledListener
{
    public function __construct(private LoggerInterface $logger)
    {
    }

    public function __invoke(LoginFailureEvent $event): void
    {
        if ($event->getException() instanceof TooManyLoginAttemptsAuthenticationException) {
            $this->logger->warning('Login throttled');
        }
    }
}
