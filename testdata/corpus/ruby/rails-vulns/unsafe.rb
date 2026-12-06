# SPDX-License-Identifier: Apache-2.0

class UsersController < ApplicationController
  skip_before_action :verify_authenticity_token

  def dangerous(host)
    system("ping -c 1 #{host}")
    User.where("email = '#{params[:email]}'")
    YAML.load(params[:payload])
    render html: "<b>#{params[:bio]}</b>".html_safe
  end
end
