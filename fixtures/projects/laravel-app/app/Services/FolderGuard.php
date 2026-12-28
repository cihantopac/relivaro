<?php

namespace App\Services;

class FolderGuard
{
    public function resolve(string $root, string $relative): string
    {
        $path = realpath($root.'/'.$relative);
        if ($path === false || ! str_starts_with($path, $root.'/')) {
            throw new \RuntimeException('outside');
        }

        return $path;
    }

    public function join(string $root, string $relative): string
    {
        return $root.'/'.$relative;
    }
}
