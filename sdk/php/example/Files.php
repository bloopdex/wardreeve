<?php

declare(strict_types=1);

/** Keeps the little that the example has in files that only its user can read. A cache in the sense of PSR-16, and just enough of a database. */
final class Files implements Psr\SimpleCache\CacheInterface
{
    public function __construct(public readonly string $directory)
    {
        if (!is_dir($directory)) mkdir($directory, 0700, true);
    }

    private function file(string $key): string { return $this->directory . '/' . hash('sha256', $key) . '.json'; }

    public function get(string $key, mixed $default = null): mixed
    {
        $v = json_decode((string) @file_get_contents($this->file($key)), true);
        return is_array($v) && ($v['until'] === null || $v['until'] > time()) ? $v['value'] : $default;
    }

    public function set(string $key, mixed $value, null|int|DateInterval $ttl = null): bool
    {
        $until = $ttl instanceof DateInterval ? (new DateTimeImmutable())->add($ttl)->getTimestamp() : ($ttl === null ? null : time() + $ttl);
        $new = $this->file($key) . bin2hex(random_bytes(6));
        return file_put_contents($new, json_encode(['key' => $key, 'value' => $value, 'until' => $until], JSON_THROW_ON_ERROR)) !== false && @rename($new, $this->file($key));
    }

    public function delete(string $key): bool { return !is_file($this->file($key)) || @unlink($this->file($key)); }

    public function has(string $key): bool { return $this->get($key) !== null; }

    public function clear(): bool { return array_product(array_map(unlink(...), glob($this->directory . '/*.json') ?: [])) !== 0; }

    public function getMultiple(iterable $keys, mixed $default = null): iterable
    {
        foreach ($keys as $k) yield $k => $this->get($k, $default);
    }

    /** @param iterable<string, mixed> $values */
    public function setMultiple(iterable $values, null|int|DateInterval $ttl = null): bool
    {
        foreach ($values as $k => $v) $this->set($k, $v, $ttl);
        return true;
    }

    public function deleteMultiple(iterable $keys): bool
    {
        foreach ($keys as $k) $this->delete($k);
        return true;
    }

    /** @return array<string, mixed> by their IDs */
    public function documents(): array
    {
        $all = [];
        foreach (glob($this->directory . '/*.json') ?: [] as $f) {
            $v = json_decode((string) file_get_contents($f), true);
            if (is_array($v) && is_string($v['key'] ?? null) && str_starts_with($v['key'], 'document.')) $all[substr($v['key'], 9)] = $v['value'];
        }
        return $all;
    }
}
