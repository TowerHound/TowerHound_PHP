<?php

defined('BASEPATH') or exit('No direct script access allowed');

class Test extends CI_Controller
{
    public function index()
    {
        echo 'Hello';
    }

    public function broken()
    {
        throw new RuntimeException('of the application');
    }

    public function show()
    {
        $json = json_decode($this->input->raw_input_stream, true);
        echo '['.(isset($json['text']) ? $json['text'] : $this->input->post('text')).']';
    }

    public function signin()
    {
        \TowerHound\CodeIgniter3\Guard::checkLogin();
        $this->login();
    }

    public function login()
    {
        if ($this->input->post('password') === 'right') {
            echo 'Welcome';

            return;
        }

        \TowerHound\CodeIgniter3\Guard::loginFailed();
        $this->output->set_status_header(401)->set_output('Wrong');
    }
}
