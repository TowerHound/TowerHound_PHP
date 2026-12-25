<?php

use Illuminate\Auth\GenericUser;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\UserProvider;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Route;

Auth::provider('fixed', function () {
    return new class implements UserProvider
    {
        public function retrieveById($identifier)
        {
            return null;
        }

        public function retrieveByToken($identifier, $token)
        {
            return null;
        }

        public function updateRememberToken(Authenticatable $user, $token) {}

        public function retrieveByCredentials(array $credentials)
        {
            return new GenericUser(['id' => 1, 'name' => 'jane', 'password' => '', 'remember_token' => '']);
        }

        public function validateCredentials(Authenticatable $user, array $credentials)
        {
            return $credentials['password'] === 'right';
        }

        public function rehashPasswordIfRequired(Authenticatable $user, array $credentials, bool $force = false) {}
    };
});

Route::get('/', function () {
    return 'Hello';
})->withoutMiddleware('web');
Route::get('/broken', function () {
    throw new RuntimeException('of the application');
})->withoutMiddleware('web');
Route::post('/echo', function (Request $request) {
    return '['.$request->input('text').']';
})->withoutMiddleware('web');
Route::post('/{path}', function (Request $request) {
    return Auth::attempt($request->only('name', 'password')) ? 'Welcome' : response('Wrong', 401);
})->where('path', 'login|signin')->withoutMiddleware('web');
