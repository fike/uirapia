# SPDX-License-Identifier: Apache-2.0

# system("ping #{host}") and User.where("x = #{y}") in comments must not trigger.
class SafeUsersController < ApplicationController
  def show(host)
    system("ping", "-c", "1", host)
    User.where("email = ?", params[:email])
    User.where(email: params[:email])
    YAML.safe_load(params[:payload])
  end

  def search(filters)
    User.where(filters)
    User.where("a" + "b" + "c")
  end
end
