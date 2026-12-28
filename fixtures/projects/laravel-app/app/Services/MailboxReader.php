<?php

namespace App\Services;

use App\Models\Account;
use App\Models\User;

/** Lines that look like the defects of UserController, and are none. */
class MailboxReader
{
    public function read(iterable $messages, object $client): array
    {
        assert($client instanceof \Countable);
        $from = [];
        foreach ($messages as $message) {
            $from[] = $message->getFrom()->first();
        }

        return $from;
    }

    public function firstAllowed(string $command): ?User
    {
        return User::where('active', 1)->get()->first(fn (User $u) => $u->allows($command));
    }

    public function configure(Account $account, ?int $limit): void
    {
        $account->balance = $limit ?? $account->balance;
        $account->save();
    }

    public function names(array $ids): array
    {
        $out = [];
        foreach ($ids as $id) {
            $out[] = User::find($id); // expect: perf/query-in-loop
        }

        return $out;
    }
}
