package fixture;

import java.io.FileOutputStream;
import java.net.URL;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpSession;

class UnsafeService {
    void login(HttpServletRequest request) throws Exception {
        String password = request.getParameter("password");
        new FileOutputStream("users.txt").write(password.getBytes());
        new URL("http://example.test/login").openConnection();
        HttpSession session = request.getSession();
        session.setAttribute("authenticated", true);
    }
}
