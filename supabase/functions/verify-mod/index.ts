import { createClient } from 'npm:@supabase/supabase-js@2';

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
};

function response(body: Record<string, unknown>, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, 'Content-Type': 'application/json' },
  });
}

Deno.serve(async (request) => {
  if (request.method === 'OPTIONS') {
    return response({ ok: true });
  }

  try {
    const { username, password } = await request.json();

    if (typeof username !== 'string' || !username.trim() || typeof password !== 'string' || !password) {
      return response({
        valid: false,
        code: 'MISSING_CREDENTIALS',
        error: 'Missing credentials',
      }, 200);
    }

    const supabaseUrl = Deno.env.get('SUPABASE_URL') ?? '';
    const supabaseAdmin = createClient(
      supabaseUrl,
      Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? ''
    );

    const { data: modRecord, error: modError } = await supabaseAdmin
      .from('mods')
      .select('user_id, is_moderator')
      .eq('username', username.trim())
      .maybeSingle();

    if (modError) {
      console.error(modError);
      return response({
        valid: false,
        code: 'SERVER_ERROR',
        error: 'Unable to look up moderator',
      }, 200);
    }

    if (!modRecord) {
      return response({
        valid: false,
        code: 'USERNAME_NOT_FOUND',
        error: 'Username not found',
      }, 200);
    }

    if (!modRecord.is_moderator) {
      return response({
        valid: false,
        code: 'ACCOUNT_NOT_MODERATOR',
        error: 'Account is not a moderator',
      }, 200);
    }

    const { data: userData, error: userError } =
      await supabaseAdmin.auth.admin.getUserById(modRecord.user_id);

    if (userError || !userData?.user?.email) {
      return response({
        valid: false,
        code: 'USER_LOOKUP_FAILED',
        error: 'Unable to verify account',
      }, 200);
    }

    const supabaseAuth = createClient(
      supabaseUrl,
      Deno.env.get('SUPABASE_ANON_KEY') ?? ''
    );

    const { data: authData, error: signInError } =
      await supabaseAuth.auth.signInWithPassword({
        email: userData.user.email,
        password,
      });

    if (signInError?.code === 'invalid_credentials' || !authData.session) {
      return response({
        valid: false,
        code: 'PASSWORD_MISMATCH',
        error: 'Password does not match',
      }, 200);
    }

    if (signInError) {
      console.error(signInError);
      return response({
        valid: false,
        code: 'SERVER_ERROR',
        error: 'Unable to verify password',
      }, 200);
    }

    return response({
      valid: true,
      code: 'SUCCESS',
      session: authData.session,
    });
  } catch (error) {
    console.error(error);
    return response({
      valid: false,
      code: 'SERVER_ERROR',
      error: 'Server error',
    }, 200);
  }
});
