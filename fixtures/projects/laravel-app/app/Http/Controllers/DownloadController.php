<?php

namespace App\Http\Controllers;

use App\Services\FolderGuard;
use Illuminate\Http\Request;

class DownloadController extends Controller
{
    public function checked(Request $request, FolderGuard $folders)
    {
        $path = $folders->resolve('/srv/files', (string) $request->query('path'));

        return response()->download($path);
    }

    public function unchecked(Request $request, FolderGuard $folders)
    {
        $path = $folders->join('/srv/files', (string) $request->query('path'));

        return response()->download($path); // expect: sec/path-traversal
    }
}
