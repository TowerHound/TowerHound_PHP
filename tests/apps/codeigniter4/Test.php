<?php

namespace App\Controllers;

use TowerHound\CodeIgniter4\Guard;

class Test extends BaseController
{
    public function index()
    {
        return 'Hello';
    }

    public function broken()
    {
        throw new \RuntimeException('of the application');
    }

    public function show()
    {
        $json = strpos($this->request->getHeaderLine('Content-Type'), 'json') !== false ? $this->request->getJSON(true) : null;

        return '['.($json['text'] ?? $this->request->getPost('text')).']';
    }

    public function signin()
    {
        Guard::checkLogin();

        return $this->login();
    }

    public function login()
    {
        if ($this->request->getPost('password') === 'right') {
            return 'Welcome';
        }

        Guard::loginFailed();

        return $this->response->setStatusCode(401)->setBody('Wrong');
    }
}
