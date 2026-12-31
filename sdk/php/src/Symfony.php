<?php

declare(strict_types=1);

namespace Wardreeve\Symfony;

use Symfony\Component\HttpKernel\Exception\ServiceUnavailableHttpException;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Authorization\Voter\Vote;
use Symfony\Component\Security\Core\Authorization\Voter\Voter;
use Symfony\Component\Security\Core\Exception\BadCredentialsException;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Component\Security\Http\AccessToken\AccessTokenHandlerInterface;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Wardreeve\Access;
use Wardreeve\Client;
use Wardreeve\Question;
use Wardreeve\Resource;
use Wardreeve\TokenException;
use Wardreeve\WardreeveException;

/** The person or service that an access token names. */
final readonly class Caller implements UserInterface
{
    public function __construct(public Access $access) {}

    /** @return non-empty-string */
    public function getUserIdentifier(): string { return $this->access->who->subject ?: throw new \LogicException('wardreeve: no subject'); }

    /** @return list<string> Who may do what is for Wardreeve to say. */
    public function getRoles(): array { return ['ROLE_USER']; }

    public function eraseCredentials(): void {}
}

/**
 * Checks access tokens, as the token_handler of a stateless firewall with access_token. If Wardreeve's keys cannot be had, the answer is 503 and not 401: nobody
 * should be sent to sign in because a server is away.
 */
final readonly class TokenHandler implements AccessTokenHandlerInterface
{
    public function __construct(private Client $wardreeve) {}

    public function getUserBadgeFrom(#[\SensitiveParameter] string $accessToken): UserBadge
    {
        try {
            $a = new Access($accessToken, $this->wardreeve->verify($accessToken));
        } catch (TokenException $e) {
            throw new BadCredentialsException('The access token is not valid.', 0, $e);
        } catch (WardreeveException $e) {
            throw new ServiceUnavailableHttpException(null, 'Access tokens cannot be checked right now.', $e);
        }
        return new UserBadge($a->who->subject, static fn () => new Caller($a));
    }
}

/**
 * Asks Wardreeve whenever something is to be granted on a Wardreeve\Resource:
 *
 *     $this->denyAccessUnlessGranted('read', new Resource('docs.document', $id));
 *
 * It names no obligations, so that a permit which has some is a refusal here; for those ask with Client::check.
 *
 * @extends Voter<string, Resource>
 */
final class AccessVoter extends Voter
{
    public function __construct(private readonly Client $wardreeve) {}

    protected function supports(string $attribute, mixed $subject): bool { return $subject instanceof Resource; }

    protected function voteOnAttribute(string $attribute, mixed $subject, TokenInterface $token, ?Vote $vote = null): bool
    {
        $user = $token->getUser();
        if (!$user instanceof Caller) {
            $vote?->addReason('Wardreeve does not know this person.');
            return false;
        }
        try {
            $d = $this->wardreeve->check(new Question($attribute, $subject, token: $user->access->token));
        } catch (WardreeveException $e) {
            throw new ServiceUnavailableHttpException(null, 'Access cannot be decided right now.', $e);
        }
        if (!$d->allowed) $vote?->addReason($d->message ?: $d->reason);
        return $d->allowed;
    }
}
