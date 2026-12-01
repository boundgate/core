<?php

/*
 * Copyright (C) 2026 Boundgate contributors
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 * OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

namespace OPNsense\Policy;

/**
 * Versioned URLs of the os-policy stylesheets and scripts.
 *
 * cache_safe() only changes with the product version, our assets change with every deployment of the plugin:
 * append the modification time of the installed file instead (?v=<mtime>), so a browser never keeps a stale copy.
 * Page controllers expose the helper to Volt with Assets::bind($this->view), views include assets with
 *   <link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy.css') }}">
 *   <script src="{{ asset.url('/ui/js/ospolicy/ospolicy_list.js') }}"></script>
 * Keep cache_safe() for stock OPNsense assets.
 * @package OPNsense\Policy
 */
class Assets
{
    /**
     * @param string $url browser path of a file below /ui/ (served from /usr/local/opnsense/www/)
     * @return string the path with ?v=<mtime>, unchanged when the file does not exist
     */
    public static function url(string $url): string
    {
        $file = self::path($url);
        $mtime = $file !== null ? @filemtime($file) : false;
        return $mtime ? $url . '?v=' . $mtime : $url;
    }

    /**
     * @param array $urls browser paths, see url()
     * @return array versioned paths, same order
     */
    public static function urls(array $urls): array
    {
        return array_map([self::class, 'url'], $urls);
    }

    /**
     * make the helper available to the templates of a page as "asset" ({{ asset.url('/ui/...') }})
     * @param \Phalcon\Mvc\View $view controller view
     */
    public static function bind($view): void
    {
        $view->asset = new self();
    }

    /**
     * @param string $url browser path
     * @return string|null file system path, null for paths outside /ui/ or containing ".."
     */
    private static function path(string $url): ?string
    {
        $url = strtok($url, '?#');
        if (!is_string($url) || !str_starts_with($url, '/ui/') || str_contains($url, '..')) {
            return null;
        }
        /* .../opnsense/mvc/app/library/OPNsense/Policy -> .../opnsense/www */
        return dirname(__DIR__, 5) . '/www/' . substr($url, strlen('/ui/'));
    }
}
