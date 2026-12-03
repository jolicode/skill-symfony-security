<?php

namespace App\Controller;

use App\Security\ProofOfWork;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\DependencyInjection\Attribute\Target;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Attribute\Route;

final class RegistrationController extends AbstractController
{
    #[Route('/api/register', methods: ['POST'])]
    public function register(
        Request $request,
        #[Target('register')] RateLimiterFactoryInterface $registerLimiter,          // hard limit
        #[Target('register_soft')] RateLimiterFactoryInterface $registerSoftLimiter, // soft limit
        ProofOfWork $proofOfWork,
    ): JsonResponse {
        $ip = $request->getClientIp();

        $registerLimiter->create($ip)->consume()->ensureAccepted(); // hard limit: 429 beyond it, challenge or not

        $suspicious = !$registerSoftLimiter->create($ip)->consume()->isAccepted(); // soft limit: beyond it, challenge required

        if ($suspicious && !$proofOfWork->verify(
            (string) $request->headers->get('X-Challenge'),
            (string) $request->headers->get('X-Challenge-Signature'),
            (string) $request->headers->get('X-Challenge-Solution'),
        )) {
            return $this->json(['error' => 'challenge_required', ...$proofOfWork->issue()], Response::HTTP_FORBIDDEN);
        }

        // Create the account here, then always answer "check your inbox" (see the enumeration section).
        return $this->json(['status' => 'check_your_inbox'], Response::HTTP_ACCEPTED);
    }
}
