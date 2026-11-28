using AutenticacionSegura.Business.Interfaces;
using AutenticacionSegura.Business.Models;
using AutenticacionSegura.Business.Services;
using AutenticacionSegura.Data;
using AutenticacionSegura.Infrastructure.Email;
using AutenticacionSegura.Security;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

var builder = WebApplication.CreateBuilder(args);
var config = builder.Configuration;

// ---------- Configuración tipada ----------
builder.Services.Configure<AuthSettings>(config.GetSection("Auth"));
builder.Services.Configure<EmailSettings>(config.GetSection("Email"));

var authSettings = config.GetSection("Auth").Get<AuthSettings>() ?? new AuthSettings();

// ---------- Capa de datos: SQL Server + EF Core ----------
var connectionString = config.GetConnectionString("DefaultConnection")
    ?? throw new InvalidOperationException("Falta la cadena de conexión 'DefaultConnection'.");

builder.Services.AddDbContext<ApplicationDbContext>(options => options.UseSqlServer(connectionString));

// ---------- Seguridad transversal: ASP.NET Core Identity ----------
builder.Services
    .AddIdentity<ApplicationUser, IdentityRole>(options =>
    {
        // Política de contraseña
        options.Password.RequiredLength = 8;
        options.Password.RequireDigit = true;
        options.Password.RequireLowercase = true;
        options.Password.RequireUppercase = true;
        options.Password.RequireNonAlphanumeric = true;

        // Correo único
        options.User.RequireUniqueEmail = true;

        // Bloqueo temporal por intentos fallidos
        options.Lockout.AllowedForNewUsers = true;
        options.Lockout.MaxFailedAccessAttempts = authSettings.MaxFailedAccessAttempts;
        options.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(authSettings.LockoutMinutes);

        options.SignIn.RequireConfirmedAccount = false;
    })
    .AddEntityFrameworkStores<ApplicationDbContext>()
    .AddDefaultTokenProviders()
    .AddErrorDescriber<SpanishIdentityErrorDescriber>();

// Vigencia del token de recuperación de contraseña
builder.Services.Configure<DataProtectionTokenProviderOptions>(options =>
{
    options.TokenLifespan = TimeSpan.FromMinutes(authSettings.ResetTokenMinutes);
});

// Valida el SecurityStamp en cada petición: deshabilitar una cuenta o cambiar la
// contraseña invalida de inmediato las cookies anteriores y refresca los roles.
builder.Services.Configure<SecurityStampValidatorOptions>(options =>
{
    options.ValidationInterval = TimeSpan.Zero;
});

// Cookie de autenticación segura
builder.Services.ConfigureApplicationCookie(options =>
{
    options.LoginPath = "/Account/Login";
    options.LogoutPath = "/Account/Logout";
    options.AccessDeniedPath = "/Account/AccessDenied";
    options.Cookie.Name = ".AutenticacionSegura.Auth";
    options.Cookie.HttpOnly = true;
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    options.Cookie.SameSite = SameSiteMode.Lax;
    options.SlidingExpiration = true;
    options.ExpireTimeSpan = TimeSpan.FromDays(authSettings.RememberMeDays);
});

// Antiforgery
builder.Services.AddAntiforgery(options =>
{
    options.Cookie.Name = ".AutenticacionSegura.Antiforgery";
    options.Cookie.HttpOnly = true;
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    options.Cookie.SameSite = SameSiteMode.Lax;
});

// ---------- Negocio e infraestructura (inyección de dependencias) ----------
builder.Services.AddScoped<IUserRepository, UserRepository>();
builder.Services.AddScoped<IAuthService, AuthService>();
builder.Services.AddScoped<IProfileService, ProfileService>();
builder.Services.AddScoped<IUserAdminService, UserAdminService>();
builder.Services.AddScoped<IEmailService, SmtpEmailService>();

// ---------- Presentación: MVC ----------
builder.Services.AddControllersWithViews(options =>
{
    options.Filters.Add(new Microsoft.AspNetCore.Mvc.AutoValidateAntiforgeryTokenAttribute());
});

var app = builder.Build();

// ---------- Inicialización: base de datos + roles + usuarios iniciales ----------
using (var scope = app.Services.CreateScope())
{
    var logger = scope.ServiceProvider.GetRequiredService<ILoggerFactory>().CreateLogger("Startup");
    var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();

    if (db.Database.GetMigrations().Any())
    {
        db.Database.Migrate();
    }
    else
    {
        // Sin migraciones generadas (o si la base se creó con database/crear_base_de_datos.sql).
        db.Database.EnsureCreated();
    }

    await DbSeeder.SeedAsync(scope.ServiceProvider);

    var emailSettings = scope.ServiceProvider.GetRequiredService<IOptions<EmailSettings>>().Value;
    if (!emailSettings.IsConfigured)
    {
        logger.LogWarning("El correo SMTP NO está configurado (Email:User, Email:Password, Email:FromAddress). " +
                          "La recuperación de contraseña no podrá enviar mensajes. Revise el README.");
    }
}

// ---------- Pipeline HTTP ----------
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Home/Error");
    app.UseHsts();
}

app.UseHttpsRedirection();

app.Use(async (context, next) =>
{
    context.Response.Headers["X-Content-Type-Options"] = "nosniff";
    context.Response.Headers["X-Frame-Options"] = "DENY";
    context.Response.Headers["Referrer-Policy"] = "strict-origin-when-cross-origin";
    await next();
});

app.UseStaticFiles();
app.UseRouting();

app.UseAuthentication();
app.UseAuthorization();

app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Home}/{action=Index}/{id?}");

app.Run();
