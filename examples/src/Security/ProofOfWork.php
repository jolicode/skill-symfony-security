<?php

namespace App\Security;

use Psr\Cache\CacheItemPoolInterface;
use Psr\Clock\ClockInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;

/**
 * Stateless proof-of-work: the challenge is signed with an HMAC, so nothing is stored until it's solved.
 * The client must find a solution such that sha256(challenge.solution) starts with N zero bits.
 * 18 bits ≈ 260,000 hashes on average: from a fraction of a second to ~2 s in a browser.
 */
final readonly class ProofOfWork
{
    private const TTL = 300;

    public function __construct(
        #[Autowire('%env(POW_SECRET)%')] #[\SensitiveParameter] private string $secret,
        private CacheItemPoolInterface $cacheApp,
        private ClockInterface $clock,
    ) {
    }

    /** @return array{challenge: string, signature: string} */
    public function issue(int $difficulty = 18): array
    {
        $challenge = \sprintf('%s.%d.%d', bin2hex(random_bytes(16)), $difficulty, $this->clock->now()->getTimestamp() + self::TTL);

        return ['challenge' => $challenge, 'signature' => hash_hmac('sha256', $challenge, $this->secret)];
    }

    public function verify(string $challenge, string $signature, string $solution): bool
    {
        if (!hash_equals(hash_hmac('sha256', $challenge, $this->secret), $signature)) { // issued by us, not tampered with
            return false;
        }

        [$salt, $difficulty, $expiresAt] = explode('.', $challenge) + ['', 0, 0];
        if ((int) $expiresAt < $this->clock->now()->getTimestamp()) {
            return false;
        }

        if (!self::hasLeadingZeroBits(hash('sha256', $challenge.$solution, true), (int) $difficulty)) {
            return false;
        }

        $item = $this->cacheApp->getItem('pow_'.$salt);
        if ($item->isHit()) { // one challenge, one use
            return false;
        }
        $this->cacheApp->save($item->set(true)->expiresAfter(self::TTL));

        return true;
    }

    private static function hasLeadingZeroBits(string $hash, int $bits): bool
    {
        $bytes = intdiv($bits, 8);
        if (0 !== strncmp($hash, str_repeat("\0", $bytes), $bytes)) {
            return false;
        }
        $rest = $bits % 8;

        return 0 === $rest || 0 === (\ord($hash[$bytes]) >> (8 - $rest));
    }
}
